"""Capability-protected local frame for the owner panel’s reviewed peer MTU operations.

The HTTP listener is loopback-only. The selected fleet, SSH credentials and
reviewed intent remain in the local Meridian process, never on the control VPS.
"""

from __future__ import annotations

import hmac
import html
import json
import logging
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

if TYPE_CHECKING:
    from collections.abc import Callable
    from meridian.core.topology import SetupIntent


class MtuRefused(ValueError):
    """A safe operator-facing refusal, with no raw provider or SSH output."""


def _same(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


@dataclass(frozen=True)
class Direction:
    source: str
    peer: str
    mtu: int


@dataclass(frozen=True)
class Review:
    direction: Direction
    action: str
    intent: SetupIntent
    base_hash: str
    review_hash: str
    detail: str


class LocalMtuBackend:
    """Use saved topology and ordinary reviewed apply, not a second route writer."""

    def __init__(self, fleet_id: str) -> None:
        if not fleet_id:
            raise MtuRefused("Initialize the fleet before managing MTU.")
        self.fleet_id = fleet_id

    def load(self):
        from meridian.cluster import ClusterConfig
        from meridian.config import SERVER_PROFILES_FILE
        from meridian.servers import ServerRegistry

        cluster = ClusterConfig.load()
        intent = cluster.topology_intent
        if (
            cluster.fleet_id != self.fleet_id or intent is None
            or intent.control.backend != "meridian" or not intent.harden
        ):
            raise MtuRefused("The selected hardened Meridian fleet changed; restart the console.")
        return cluster, intent, ServerRegistry(SERVER_PROFILES_FILE)

    def inventory(self) -> tuple[list[tuple[str, str]], list[str]]:
        from meridian.diagnostics.mtu_probe import peer_ipv4

        cluster, intent, registry = self.load()
        servers = []
        for ref in intent.display_server_refs():
            entry = registry.find(ref)
            if entry is None:
                continue
            try:
                peer_ipv4(entry.host)
            except ValueError:
                continue
            servers.append((ref, f"{entry.name or ref} ({entry.host})"))
        labels = dict(servers)
        routes = [
            f"{labels.get(route.source_server_ref, route.source_server_ref)} → "
            f"{labels.get(route.peer_server_ref, route.peer_server_ref)}: MTU {route.mtu}, MSS {route.mtu - 40}"
            for route in intent.peer_mtu
        ]
        if cluster.pending_plan_hash:
            routes.append("Есть незавершённый план. Проверьте статус и возобновите тот же план.")
        return servers, routes

    @staticmethod
    def _entries(intent, registry, direction: Direction):
        from meridian.diagnostics.mtu_probe import peer_ipv4

        refs = set(intent.declared_server_refs())
        if direction.source == direction.peer or not {direction.source, direction.peer} <= refs:
            raise MtuRefused("Select two different saved servers from this fleet.")
        source, peer = registry.find(direction.source), registry.find(direction.peer)
        if source is None or peer is None or peer_ipv4(source.host) == peer_ipv4(peer.host):
            raise MtuRefused("Two different saved IPv4 hosts are required.")
        if not 1280 <= direction.mtu <= 1500:
            raise MtuRefused("MTU must be between 1280 and 1500.")
        return source, peer

    def observe(self, direction: Direction, *, probe: bool) -> str:
        from meridian.diagnostics.path_mtu import check_path_mtu
        from meridian.diagnostics.peer_route_status import check_peer_route_status, managed_route_owner
        from meridian.resolve import connection_for_entry

        _cluster, intent, registry = self.load()
        source, peer = self._entries(intent, registry, direction)
        conn = connection_for_entry(source)
        if probe:
            check = check_path_mtu(conn, peer.host)
        else:
            owner = managed_route_owner(self.fleet_id, source.id, peer.id)
            check = check_peer_route_status(conn, source.host, peer.host, owner)
        return "\n".join(
            f"{finding.status.upper()}: {finding.message}\n{finding.remediation}".strip()
            for finding in check.findings
        )

    def _review(self, cluster, intent, registry, direction: Direction, action: str) -> Review:
        from meridian.commands._helpers import reviewed_runtime
        from meridian.core.setup import SetupDraft
        from meridian.core.topology import PeerMtuIntent, SetupIntent
        from meridian.diagnostics.peer_route_review import RouteReviewRefused, review_peer_route, route_snapshot_command
        from meridian.reconciler.peer_mtu_identity import peer_mtu_binding_payload
        from meridian.reconciler.peer_mtu_lifecycle import PeerMtuLifecycleCandidate
        from meridian.resolve import connection_for_entry
        from meridian.setup.profile_review import profile_review_needed

        source, peer = self._entries(intent, registry, direction)
        pair = (direction.source, direction.peer)
        matches = [
            route for route in intent.peer_mtu
            if (route.source_server_ref, route.peer_server_ref) == pair
        ]
        routes = list(intent.peer_mtu)
        runtime = reviewed_runtime(registry, cluster)
        current = runtime.review(SetupDraft.from_intent(intent), cluster=cluster)
        if not cluster.active_plan_hash or cluster.people_adoption is not None:
            raise MtuRefused("Finish existing setup or people adoption in the CLI first.")
        if cluster.pending_plan_hash:
            if action != "resume" or cluster.pending_plan_hash != current.plan.plan_hash:
                raise MtuRefused("A pending topology must be resumed before editing peer MTU.")
        elif action == "resume":
            raise MtuRefused("No pending plan to resume.")
        elif cluster.active_plan_hash != current.plan.plan_hash:
            raise MtuRefused("The existing topology is not current. Review and apply it in the CLI first.")
        if profile_review_needed(cluster, intent):
            raise MtuRefused("This fleet requires an access-profile review. Use the reviewed CLI apply.")

        if action == "add":
            if matches:
                raise MtuRefused("Retire the saved direction first; replacement is not automatic.")
            result = connection_for_entry(source).run(route_snapshot_command(peer.host), timeout=20, sudo=False)
            if result.returncode:
                raise MtuRefused("Remote route evidence unavailable.")
            try:
                evidence = review_peer_route(result.stdout, peer.host, direction.mtu)
            except RouteReviewRefused as exc:
                raise MtuRefused(str(exc)) from exc
            if evidence.source != source.host:
                raise MtuRefused("Observed source address differs from the saved host.")
            routes.append(PeerMtuIntent(
                source_server_ref=source.id, peer_server_ref=peer.id, mtu=evidence.mtu,
                review_fingerprint=evidence.fingerprint,
            ))
            detail = (
                f"{source.host} → {peer.host}/32 via {evidence.gateway} dev {evidence.device}\n"
                f"MTU {evidence.mtu}; MSS {evidence.advmss}; fingerprint {evidence.fingerprint}"
            )
        elif action == "remove":
            if len(matches) != 1:
                raise MtuRefused("No saved direction to retire.")
            route = matches[0]
            routes.remove(route)
            detail = f"Удаление {source.host} → {peer.host}, MTU {route.mtu}; отключение восстановления."
        elif action == "resume":
            selected = list(matches)
            for binding in current.retiring:
                if binding.resource_kind != "peer_mtu":
                    raise MtuRefused("Pending plan also retires unrelated resources; resume via CLI.")
                payload = peer_mtu_binding_payload(self.fleet_id, binding)
                if (payload.server_ref, payload.peer_server_ref) == pair:
                    selected.append(payload)
            if len(selected) != 1:
                raise MtuRefused("Select the single pending MTU direction; otherwise resume via CLI.")
            detail = f"Возобновление {source.host} → {peer.host}; MTU {selected[0].mtu}."
        else:
            raise MtuRefused("Unsupported review operation.")

        desired = SetupIntent.model_validate({**intent.model_dump(mode="json"), "peer_mtu": routes})
        reviewed = runtime.review(SetupDraft.from_intent(desired), cluster=cluster)
        other = lambda plan: {r.logical_id: r.desired_hash for r in plan.resources if r.payload.kind != "peer_mtu"}
        if other(current.plan) != other(reviewed.plan) or any(
            b.resource_kind != "peer_mtu" for b in reviewed.retiring
        ):
            raise MtuRefused("This review would change unrelated topology; use the CLI.")

        # Do not apply incidental repair or another MTU direction in this console.
        inspection = runtime.inspect_intent(intent)
        if inspection.fence_warning:
            raise MtuRefused("The existing control-service fence refused this local fleet.")
        for row in inspection.inspections:
            payload = row.action.resource.payload
            is_selected = payload.kind == "peer_mtu" and (
                payload.server_ref, payload.peer_server_ref
            ) == pair
            if not row.converged and not is_selected:
                raise MtuRefused("Another resource requires repair; use meridian plan/apply first.")
        addresses = {}
        connections = {}
        for ref in sorted(intent.declared_server_refs()):
            entry = registry.find(ref)
            if entry is not None:
                addresses[ref] = entry.host
                connections[ref] = connection_for_entry(entry)
        lifecycle = PeerMtuLifecycleCandidate(self.fleet_id, connections.__getitem__, addresses, lambda *_: False)
        transition = lifecycle.preflight(reviewed.plan, cluster)
        selected_ids = {
            r.logical_id for r in reviewed.plan.resources
            if r.payload.kind == "peer_mtu" and (r.payload.server_ref, r.payload.peer_server_ref) == pair
        }
        selected_ids.update(
            b.logical_id for b in reviewed.retiring if b.resource_kind == "peer_mtu"
            and (lambda p: (p.server_ref, p.peer_server_ref) == pair)(peer_mtu_binding_payload(self.fleet_id, b))
        )
        if any(step != "already-committed" and logical_id not in selected_ids for logical_id, step in transition.desired):
            raise MtuRefused("Another MTU direction would change; review through the CLI.")
        if any(logical_id not in selected_ids for logical_id, _state in transition.retiring):
            raise MtuRefused("Another MTU direction would be retired; review through the CLI.")
        return Review(direction, action, desired, current.review_hash, reviewed.review_hash, detail)

    def review(self, direction: Direction, action: str) -> Review:
        return self._review(*self.load(), direction, action)

    def apply(self, reviewed: Review, confirm: Callable[[str, float], bool]) -> str:
        from meridian.commands._helpers import reviewed_runtime

        cluster, intent, registry = self.load()
        fresh = self._review(cluster, intent, registry, reviewed.direction, reviewed.action)
        if fresh != reviewed:
            raise MtuRefused("The reviewed topology or route changed. Obtain a fresh preview.")
        runtime = reviewed_runtime(registry, cluster, peer_mtu_confirm=confirm, peer_mtu_only=True)
        result = runtime.apply_intent(reviewed.intent, expected_plan_hash=reviewed.review_hash)
        if not result.all_succeeded:
            # Do not expose remote command output or credentials to the browser.
            raise MtuRefused("Apply did not converge. Check route status and local terminal; a staged route may roll back.")
        return f"Топология подтверждена. Поколение {result.generation}. Проверьте статус маршрута."


@dataclass(frozen=True)
class Prompt:
    token: str
    word: str
    deadline: float


class MtuBrowserSession:
    """Single local operation, one-time review and challenge tokens, bounded confirmation."""

    def __init__(self, backend) -> None:
        self.backend = backend
        self.servers, self.routes = backend.inventory()
        self.lock = threading.Condition()
        self.worker: threading.Thread | None = None
        self.running = False
        self.closed = False
        self.message = ""
        self.direction: Direction | None = None
        self.reviewed: Review | None = None
        self.active_review: Review | None = None
        self.review_token = ""
        self.review_deadline = 0.0
        self.prompt: Prompt | None = None
        self.answer = False

    def _run(self, work) -> None:
        try:
            message = work()
        except MtuRefused as exc:
            message = str(exc)
        except Exception:
            # The operator's terminal has the diagnostic; HTML never includes exceptions.
            logging.getLogger(__name__).exception("Local MTU operation failed")
            message = "Операция не завершена. Проверьте журнал в терминале и состояние маршрута."
        try:
            servers, routes = self.backend.inventory()
        except Exception:
            servers, routes = self.servers, self.routes
        with self.lock:
            self.message = message
            self.servers, self.routes = servers, routes
            self.running = False
            self.active_review = None
            self.lock.notify_all()

    def _start(self, work) -> None:
        self.running = True
        self.message = "Выполняется проверка..."
        self.worker = threading.Thread(target=self._run, args=(work,), name="meridian-mtu-operation")
        self.worker.start()

    def submit(self, fields: dict[str, str]) -> str | None:
        """Return a safe form error, or None after accepting the operation."""
        action = fields.get("action", "")
        with self.lock:
            if self.closed:
                return "Сеанс закрыт. Откройте панель через новый туннель."
            if action == "answer":
                if (
                    self.prompt is None or time.monotonic() >= self.prompt.deadline
                    or not _same(fields.get("token", ""), self.prompt.token)
                    or fields.get("word") not in (self.prompt.word, "CANCEL")
                ):
                    return "Неверное или просроченное подтверждение. Проверьте текущий запрос."
                self.answer = fields["word"] == self.prompt.word
                self.prompt = None
                self.lock.notify_all()
                return None
            if self.running:
                return "Операция уже выполняется. Дождитесь результата."
            if action == "apply":
                if (
                    self.reviewed is None or time.monotonic() >= self.review_deadline
                    or not _same(fields.get("token", ""), self.review_token)
                    or fields.get("word") != "APPLY"
                ):
                    return "Неверное подтверждение APPLY или срок проверки истёк."
                reviewed = self.reviewed
                self.reviewed, self.review_token = None, ""
                self.active_review = reviewed
                self._start(lambda: self.backend.apply(reviewed, self.confirm))
                return None
            if action not in ("probe", "status", "add", "remove", "resume"):
                return "Неизвестное действие."
            try:
                mtu = int(fields.get("mtu", ""))
            except ValueError:
                return "MTU должен быть целым числом от 1280 до 1500."
            if not 1280 <= mtu <= 1500:
                return "MTU должен быть целым числом от 1280 до 1500."
            if "direction" in fields:
                try:
                    pair = json.loads(fields["direction"])
                except (ValueError, RecursionError):
                    return "Выберите допустимое направление между серверами."
                if (
                    "source" in fields or "peer" in fields or not isinstance(pair, list)
                    or len(pair) != 2 or not all(isinstance(ref, str) for ref in pair)
                ):
                    return "Выберите допустимое направление между серверами."
                source, peer = pair
            else:
                source, peer = fields.get("source", ""), fields.get("peer", "")
            refs = {ref for ref, _label in self.servers}
            if source == peer:
                return "Источник и назначение должны быть разными серверами."
            if not {source, peer} <= refs:
                return "Выберите направление между серверами текущего флота."
            direction = Direction(source, peer, mtu)
            self.direction = direction
            self.reviewed, self.review_token = None, ""
            if action in ("probe", "status"):
                self._start(lambda: self.backend.observe(direction, probe=action == "probe"))
            else:
                def review() -> str:
                    reviewed = self.backend.review(direction, action)
                    with self.lock:
                        self.reviewed = reviewed
                        self.review_token = secrets.token_urlsafe(32)
                        self.review_deadline = time.monotonic() + 300
                    return "Проверка завершена. Настройки не изменены."
                self._start(review)
            return None

    def confirm(self, word: str, seconds: float) -> bool:
        with self.lock:
            if self.closed or word not in ("COMMIT", "RETIRE") or seconds <= 0:
                return False
            self.answer = False
            deadline = time.monotonic() + seconds
            self.prompt = Prompt(secrets.token_urlsafe(32), word, deadline)
            while self.prompt is not None and not self.closed:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.lock.wait(remaining)
            self.prompt = None
            return not self.closed and self.answer and time.monotonic() < deadline

    def close(self) -> None:
        with self.lock:
            self.closed = True
            self.answer = False
            self.prompt = None
            self.lock.notify_all()
            worker = self.worker
        if worker is not None:
            worker.join()

    def page(self, *, error: str = "") -> str:
        e = html.escape
        with self.lock:
            remaining = max(0, int(self.prompt.deadline - time.monotonic())) if self.prompt else 0
            refresh = '<meta http-equiv="refresh" content="2">' if self.running and not self.prompt else ""
            pairs = [
                (source, peer, f"{source_label} → {peer_label}")
                for source, source_label in self.servers
                for peer, peer_label in self.servers
                if source != peer
            ]
            chosen = (self.direction.source, self.direction.peer) if self.direction else None
            if pairs and not any((source, peer) == chosen for source, peer, _ in pairs):
                chosen = pairs[0][:2]
            mtu = self.direction.mtu if self.direction else 1450
            options = "".join(
                f'<option value="{e(json.dumps([source, peer]))}"'
                f'{" selected" if (source, peer) == chosen else ""}>{e(label)}</option>'
                for source, peer, label in pairs
            )
            routes = "".join(f"<li>{e(route)}</li>" for route in self.routes) or "<li>Нет сохранённых маршрутов.</li>"
            controls = ""
            if self.prompt:
                word = self.prompt.word
                explanation = (
                    "Проверьте работу VPN. Без подтверждения независимый таймер удалит временный маршрут."
                    if word == "COMMIT" else "Будет удалён только проверенный принадлежащий флоту маршрут."
                )
                controls = (
                    '<section class="attention"><h2>Требуется подтверждение</h2>'
                    f'<p>{e(explanation)} Осталось около {remaining} с (на момент загрузки страницы).</p>'
                    f'<pre>{e(self.active_review.detail if self.active_review else "")}</pre>'
                    '<form method="post">'
                    '<input type="hidden" name="action" value="answer">'
                    f'<input type="hidden" name="token" value="{e(self.prompt.token)}">'
                    f'<label>Введите {word}<input name="word" required autocomplete="off"></label>'
                    '<button>Подтвердить</button></form><form method="post">'
                    '<input type="hidden" name="action" value="answer">'
                    f'<input type="hidden" name="token" value="{e(self.prompt.token)}">'
                    '<button class="secondary" name="word" value="CANCEL">Отмена</button></form></section>'
                )
            elif self.running:
                controls = "<section><h2>Выполняется операция</h2><p>Не закрывайте терминал. Страница обновляется автоматически.</p></section>"
            else:
                if self.reviewed and time.monotonic() < self.review_deadline:
                    controls = (
                        '<section class="attention"><h2>Проверенный план</h2>'
                        f'<pre>{e(self.reviewed.detail)}\nReview: {e(self.reviewed.review_hash)}</pre>'
                        '<p>Введите APPLY, чтобы начать применение. Маршрут потребует отдельного подтверждения.</p>'
                        '<form method="post"><input type="hidden" name="action" value="apply">'
                        f'<input type="hidden" name="token" value="{e(self.review_token)}">'
                        '<label>APPLY<input name="word" required autocomplete="off"></label>'
                        '<button>Начать применение</button></form></section>'
                    )
                controls += (
                    '<section><h2>Направление</h2><form method="post">'
                    f'<div class="fields"><label>Источник → назначение<select name="direction" required>{options}</select></label>'
                    f'<label>MTU, байт<input type="number" min="1280" max="1500" name="mtu" value="{mtu}" required></label></div>'
                    '<div class="actions"><button name="action" value="probe">Диагностика</button>'
                    '<button name="action" value="status" class="secondary">Статус</button>'
                    '<button name="action" value="add" class="secondary">Проверить установку</button>'
                    '<button name="action" value="remove" class="secondary">Проверить удаление</button>'
                    '<button name="action" value="resume" class="secondary">Возобновить план</button></div></form>'
                    '<p class="hint">MTU применяется только к выбранному IPv4-направлению. Повышение скорости не гарантируется.</p>'
                    '</section>'
                ) if pairs else '<section><p>Для диагностики нужны как минимум два сервера.</p></section>'
            alert = f'<section class="attention" role="alert">{e(error)}</section>' if error else ""
            return (
                '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                f'{refresh}<title>Meridian · MTU</title><style>{CSS}</style></head><body><main>'
                '<p class="hint">Проверенные маршруты между серверами выбранного флота.</p>'
                f'{alert}{controls}<section><h2>Сохранено в топологии</h2><ul>{routes}</ul>'
                '<p class="hint">Фактическое состояние и восстановление проверяются кнопкой «Статус».</p></section>'
                f'<section><h2>Результат</h2><pre aria-live="polite">{e(self.message or "Выберите направление и действие.")}</pre>'
                '<a href="./">Обновить страницу</a></section>'
                '</main></body></html>'
            )


CSS = """
:root{color-scheme:light;font-family:system-ui,sans-serif;background:#f7f5f0;color:#24252b}
*{box-sizing:border-box}body{margin:0}main{max-width:100%;margin:0 auto;padding:0 4px 16px}
header{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #dcd8cf;padding-bottom:18px}
.brand{font:700 25px Georgia,serif;color:#272737}.local{font-size:13px;color:#696969}
h1{font:700 36px Georgia,serif;margin:28px 0 6px}h2{font-size:19px;margin:0 0 16px}
section{background:#fff;border:1px solid #dedbd4;border-radius:12px;padding:22px;margin-top:18px}
section.attention{border:2px solid #b38632;background:#fffbef}.fields{display:flex;flex-wrap:wrap;gap:12px}
label{display:flex;flex-direction:column;gap:6px;flex:1;font-size:14px;font-weight:600}
select,input{font:inherit;width:100%;max-width:100%;min-width:130px;border:1px solid #ccc7bc;background:#fff;border-radius:7px;padding:10px;color:#222}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:18px}button{font:600 14px system-ui;border:1px solid #9d762d;border-radius:7px;background:#c79540;color:#211b11;padding:10px 14px;cursor:pointer}
button.secondary{background:#fff;border-color:#cfcac1}form+form{margin-top:10px}form>label+button{margin-top:12px}
.hint{color:#63656d;font-size:14px;line-height:1.6}pre{font:13px/1.6 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;background:#f6f5f2;padding:12px;border-radius:8px}
a{color:#76501e}li{margin:7px 0;overflow-wrap:anywhere}
@media(max-width:640px){.fields{display:grid;grid-template-columns:1fr}h1{font-size:30px}section{padding:16px}}
"""


def trusted_panel_origin(panel_url: str) -> str:
    parsed = urlsplit(panel_url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or any(ord(c) < 33 or ord(c) > 126 for c in parsed.netloc)
            or not all(c.isalnum() or c in ".-:[]" for c in parsed.netloc)):
        raise MtuRefused("A valid saved HTTPS panel origin is required.")
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}" + (f":{parsed.port}" if parsed.port not in (None, 443) else "")


class LocalMtuHttpServer(ThreadingHTTPServer):
    """No wildcard bind, cross-origin requests, external assets or writable GETs."""

    daemon_threads = True

    def __init__(self, session: MtuBrowserSession, panel_url: str) -> None:
        self.session = session
        self.panel_origin = trusted_panel_origin(panel_url)
        self.capability = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", 0), LocalMtuHandler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.path = f"/{self.capability}/"
        self.url = f"http://{self.authority}{self.path}"
        self.pairing_code = f"{self.server_port}/{self.capability}"

    def handle_error(self, request, client_address) -> None:
        # Do not print request data, including the capability, on local disconnects.
        pass


class LocalMtuHandler(BaseHTTPRequestHandler):
    server: LocalMtuHttpServer

    def setup(self) -> None:
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args) -> None:
        # Do not log the local capability URL.
        pass

    def _allowed(self) -> bool:
        return (
            _same(self.path, self.server.path)
            and self.headers.get_all("Host") == [self.server.authority]
            and self.headers.get_all("Sec-Fetch-Dest") == ["iframe"]
            and self.headers.get_all("Sec-Fetch-Mode") == ["navigate"]
        )

    def _reply(self, status: int, body: str = "", *, redirect: bool = False) -> None:
        content = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        # Do not suppress the Origin on same-origin form submissions. No referrer leaves loopback.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            f"frame-ancestors {self.server.panel_origin}; base-uri 'none'")
        if redirect:
            self.send_header("Location", self.server.path)
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        if not self._allowed():
            self._reply(404)
            return
        self._reply(200, self.server.session.page())

    def do_POST(self) -> None:
        if not self._allowed():
            self._reply(404)
            return
        if (self.headers.get_all("Origin") != [f"http://{self.server.authority}"]
                or self.headers.get_all("Sec-Fetch-Site") != ["same-origin"]):
            self._reply(403)
            return
        if self.headers.get_content_type() != "application/x-www-form-urlencoded" or self.headers.get("Transfer-Encoding"):
            self._reply(400)
            return
        try:
            lengths = self.headers.get_all("Content-Length")
            if lengths is None or len(lengths) != 1:
                raise ValueError("Invalid length.")
            length = int(lengths[0])
            if not 0 < length <= 4096:
                raise ValueError("Invalid length.")
            self.connection.settimeout(5)
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete request.")
            params = parse_qs(raw.decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=8, errors="strict")
            if any(len(value) != 1 for value in params.values()):
                raise ValueError("Duplicate form fields.")
            fields = {key: value[0] for key, value in params.items()}
        except (OSError, UnicodeError, ValueError):
            self._reply(400)
            return
        error = self.server.session.submit(fields)
        if error is not None:
            self._reply(409, self.server.session.page(error=error))
            return
        self._reply(303, redirect=True)


@contextmanager
def open_mtu_frame(fleet_id: str, panel_url: str):
    """Run the embedded frame only while the existing SSH panel tunnel is open."""
    session = MtuBrowserSession(LocalMtuBackend(fleet_id))
    with LocalMtuHttpServer(session, panel_url) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.pairing_code
        finally:
            session.close()
            server.shutdown()
            worker.join(timeout=2)
