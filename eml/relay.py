from __future__ import annotations

import ipaddress

from eml.parser import ReceivedHop


def _find_origin(received: list[ReceivedHop]) -> tuple[str, ReceivedHop] | None:
    for hop in reversed(received):
        for candidate in hop.from_values:
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not address.is_private:
                return str(address), hop
    return None


def find_origin_ip(received: list[ReceivedHop]) -> str | None:
    found = _find_origin(received)
    return found[0] if found else None


def find_origin_hop(received: list[ReceivedHop]) -> ReceivedHop | None:
    """Return the Received: hop that recorded receiving the origin IP.

    Lets callers name which hop the origin IP came from (e.g. in report
    body text) without changing find_origin_ip's existing str | None
    signature/callers.
    """
    found = _find_origin(received)
    return found[1] if found else None
