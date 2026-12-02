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
1. State the overall verdict (ready / not ready) and all three scores as percentages, with a
   one-line gloss on each: the overall score (ipv6_only_score), the HTTP score
   (ipv6_only_http_score, based on the IPv6 connections actually observed during the crawl),
   and the DNS score (ipv6_only_dns_score, based on IPv6-only DNS resolution). Explain briefly
   if they diverge.
2. Show a table of all hosts grouped by readiness verdict (ready / not ready) — not by address
   family, since a host may have several addresses of different families and the verdict is
   per host. For each host show the resources loaded, the address families of its IPs, and the
   hosting provider from WHOIS. NAT64 addresses are IPv4-only destinations reached via the
   NAT64 gateway — they do NOT count as IPv6 support; show them as IPv4 and strip the
   '64:ff9b::' prefix for readability. Always take the verdict from the tool's report rather
   than inferring it from the IP addresses alone.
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
