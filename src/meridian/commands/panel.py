"""`meridian panel` — open the fleet's web panel yourself.

Prints the control service's web panel URL and, until the panel has an owner
(or with `--setup-link`), a one-time setup link.
"""

from __future__ import annotations

import os
import sys
from contextlib import ExitStack

from rich.markup import escape

from meridian.admin_tunnel import open_panel_tunnel
from meridian.cluster import ClusterConfig
from meridian.console import err_console, fail
from meridian.control.client import ControlClient, ControlServiceError, ControlServiceNotFound
from meridian.core.errors import LocalStateError, RemnawaveFleetError
from meridian.panel_browser import open_admin_browser


def run(*, setup_link: bool = False, tunnel: bool = False, open_browser: bool = False) -> None:
    """Print the web panel's URL; a setup link only on request or first use."""
    if open_browser and not tunnel:
        fail("--open requires --tunnel.", hint_type="user")
    try:
        cluster = ClusterConfig.load()
    except (LocalStateError, OSError, ValueError) as exc:
        fail(f"Cannot read the fleet configuration: {exc}", hint_type="user")
    panel = cluster.panel
    if not panel.url:
        fail("No panel is deployed yet.", hint="Deploy one first: meridian deploy SERVER", hint_type="user")
    if not cluster.runs_control_service:
        fail(RemnawaveFleetError())
    try:
        if tunnel:
            with open_panel_tunnel(cluster.panel) as (proxy, process):
                previous = os.environ.get("MERIDIAN_ADMIN_PROXY")
                os.environ["MERIDIAN_ADMIN_PROXY"] = proxy
                try:
                    with ExitStack() as stack:
                        pairing_code = None
                        intent = cluster.topology_intent
                        if (not setup_link and sys.stdin.isatty() and sys.stdout.isatty()
                                and cluster.fleet_id and intent is not None
                                and intent.control.backend == "meridian" and intent.harden):
                            from meridian.peer_mtu_browser import open_mtu_frame

                            try:
                                pairing_code = stack.enter_context(open_mtu_frame(cluster.fleet_id, panel.display_url))
                            except (OSError, ValueError, LocalStateError):
                                # A local MTU helper failure must not block ordinary panel access.
                                err_console.print("  MTU helper unavailable; the owner panel remains accessible.")
                        print_panel_access(cluster, setup_link=setup_link, proxy=proxy)
                        err_console.print(f"  Browser HTTPS CONNECT proxy: [bold]{escape(proxy)}[/bold]")
                        err_console.print(f"  CLI (another terminal): export MERIDIAN_ADMIN_PROXY={escape(proxy)}")
                        if pairing_code:
                            err_console.print("  MTU / MSS is available in Servers.")
                            err_console.print(f"  Manual connection code (secret, only if needed): [bold]{escape(pairing_code)}[/bold]")
                        err_console.print("  Use this proxy in a dedicated browser profile. Keep this terminal open; Ctrl+C closes it.")
                        if open_browser:
                            opened = (open_admin_browser(panel.display_url, proxy, mtu_code=pairing_code)
                                      if pairing_code else open_admin_browser(panel.display_url, proxy))
                            if opened:
                                err_console.print("  Browser received the panel address. Use the printed setup link manually if required.")
                            else:
                                err_console.print("  Browser launch not confirmed. Open the printed URL manually through the proxy.")
                        process.wait()
                        fail("SSH panel tunnel closed unexpectedly.", hint_type="user")
                finally:
                    if previous is None:
                        os.environ.pop("MERIDIAN_ADMIN_PROXY", None)
                    else:
                        os.environ["MERIDIAN_ADMIN_PROXY"] = previous
        else:
            print_panel_access(cluster, setup_link=setup_link)
    except ControlServiceNotFound:
        fail(
            "This control service predates the web panel.",
            hint="Update it from here, then run meridian panel again: meridian apply",
            hint_type="user",
        )
    except ControlServiceError as exc:
        fail(exc)
    except (OSError, ValueError):
        fail("Could not open panel tunnel. Check the saved SSH host, key and private ingress.", hint_type="user")


def print_panel_access(cluster: ClusterConfig, *, setup_link: bool, proxy: str | None = None) -> None:
    """The web panel's URL, and a one-time setup link when one is due; raises ControlServiceError."""
    url = cluster.panel.display_url
    # Minting a link changes nothing a snapshot keeps (`ui_*` tables never ride one), so no backup pull follows.
    args = (cluster.panel.url, cluster.panel.api_token)
    connection = (
        ControlClient(*args, report_mutations=False, proxy=proxy)
        if proxy is not None else ControlClient(*args, report_mutations=False)
    )
    with connection as client:
        owner = client.owner_status()
        # Only --setup-link asks for a reset: bare `panel` on a fresh service gets a setup link, never a reset.
        grant = client.issue_setup_link(reset=setup_link) if setup_link or not owner.exists else None

    err_console.print()
    err_console.print("  [bold]Meridian web panel[/bold]")
    err_console.print(f"  URL         [bold]{escape(url)}[/bold]")
    if grant is not None:
        err_console.print(f"  Setup link  [bold]{escape(url)}#setup={escape(grant.token)}[/bold]")
        if grant.purpose == "reset":
            err_console.print(
                "              [dim]Works once, for 15 minutes. It sets a new password, turns the sign-in[/dim]\n"
                "              [dim]code off, removes every passkey, and signs out every device.[/dim]"
            )
        else:
            err_console.print(
                "              [dim]Works once, for 15 minutes. Open it to choose the owner's password.[/dim]"
            )
    else:
        code = "with a sign-in code" if owner.totp_enabled else "sign-in code off"
        err_console.print(f"  Owner       set up ({code})")
        err_console.print("  [dim]Lost the password? A fresh setup link: meridian panel --setup-link[/dim]")
    err_console.print()
    err_console.print("  [dim]Treat the URL and any setup link like passwords; neither is ever saved in a log.[/dim]")
    err_console.print(
        "  [bold]The web panel changes[/bold] people, subscription settings, server billing, API tokens, and privacy."
    )
    err_console.print(
        "  [bold]Server topology changes here[/bold], with meridian: the control server never holds SSH keys."
    )
    err_console.print()

