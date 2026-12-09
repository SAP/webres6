# SPDX-FileCopyrightText: 2026 SAP SE and IPv6 Web Resource Checker contributors
#
# SPDX-License-Identifier: Apache-2.0

from typing import Annotated

from webres6_mcp.server import mcp


@mcp.prompt()
def check_ipv6_readiness(
    url: Annotated[str, "The URL of the website to check"],
) -> str:
    """Prompt to check and explain a website's IPv6-only readiness."""
    return f"""Check the IPv6-only readiness of {url} using the check_website_ipv6only_readiness tool.

Ask the user whether the result should be added to the public scoreboard before running the
check, and set the tool's scoreboard argument accordingly.

Once you have the report, present the findings as follows:
1. State the overall verdict (IPv6-Only ready / not ready) and ipv6_only_score scores as percentage.
   If the detail scores (ipv6_only_http_score, based on the resources loadable from IPv6-only clients
   from a HTTP perspective), the DNS score (ipv6_only_dns_score, based on IPv6-only DNS resolution),
   or the ipv6_score (based on what actually was loaded via IPv6 during the test) significantly
   differ, show also the differing scores and s short explanation.
   Note that ipv6_score and ipv6_only_*score measure different things: a site can load
   resources over IPv6 (high ipv6_score) yet still fail IPv6-only readiness (low
   ipv6_only_score) if any host has no AAAA record or a DNS failure. Explain briefly
   if the scores diverge.
2. Show a table of all hosts grouped by readiness verdict (ready / not ready) — not by address
   family, since a host may have several addresses of different families and the verdict is
   per host. For each host show the resources loaded, the address families of its IPs (treat
   NAT64 addresses as IPv4 and strip the '64:ff9b::' prefix — do not explain NAT64 or show it
   in the table unless the user asks), and the hosting provider from WHOIS.
   Always take the verdict from the tool's report rather than inferring it from the IP addresses alone.
3. For hosts that are not IPv6-only ready, state whether they are first-party (their eTLD+1
   matches the report's `domain`) or third-party, and give hints about what it would take to
   fix the issue. For DNS failures consult the host's dns_trace resource; for connection-level
   detail use its happy_eyeballs resource. Flag corner cases explicitly — in particular, a host
   scored ready despite the IPv6-only probe returning NOERROR with no AAAA records, which is
   usually a resolver/vantage-point difference rather than a guarantee of IPv6 reachability.
4. Summarize which parts of the page a user on a strict-IPv6-only network would be unable to load.
5. Give recommendations for improving IPv6-only readiness, covering DNS, hosting, and network
   configuration.
"""
