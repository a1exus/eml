from __future__ import annotations

import ipaddress

from eml.parser import ReceivedHop


def find_origin_ip(received: list[ReceivedHop]) -> str | None:
    for hop in reversed(received):
        for candidate in hop.from_values:
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not address.is_private:
                return str(address)
    return None
