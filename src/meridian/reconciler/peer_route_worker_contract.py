"""Static installation contract for the peer-route worker."""

# Rendered only; no installation is performed by this module.
RESTORE_UNIT = """[Unit]
Description=Restore reviewed IPv4 peer route
Wants=network-online.target
After=network-online.target
ConditionPathExists=/var/lib/netmtu/%i.json

[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=90s
ExecStart=/usr/bin/python3 -I /usr/lib/netmtu/worker.zip restore %i

[Install]
WantedBy=multi-user.target
"""

