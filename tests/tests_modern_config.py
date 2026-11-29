"""Modern engine: configuration validation, proxy matchers, meta handling,
RFC 7239 quoting and address classes. Each test pins a behavior that the
exhaustive matrices in tests_modern_matrix.py cannot reach."""

import ipaddress
import unittest
import warnings
from typing import ClassVar

from python_ipware import IpWare
from python_ipware.modern.parsers import (
    TIER_PRIVATE,
    TIER_REJECT,
    _has_unclosed_quote,
    ip_tier,
    split_proxy_chain,
    split_unquoted,
)

ip = ipaddress.ip_address
CLIENT = ip("8.8.8.8")


def setUpModule():
    # Legacy is deprecated; the few comparisons against it here are on purpose.
    warnings.filterwarnings("ignore", message=r"The legacy engine", category=DeprecationWarning)


def trusted_via(proxy_entry, hop, strict=True):
    """Resolve ``8.8.8.8, <hop>`` with a single trusted proxy entry."""
    meta = {"HTTP_X_FORWARDED_FOR": f"8.8.8.8, {hop}"}
    return IpWare(proxy_list=[proxy_entry]).get_client_ip(meta, strict)


class TestConstructorValidation(unittest.TestCase):
    def test_rejected_configs(self):
        cases = [
            {"proxy_count": -1},
            {"proxy_count": True},
            {"proxy_count": 1.5},
            {"proxy_count": "1"},
            {"proxy_list": "10.0.0.1"},  # bare string, would explode per character
            {"proxy_list": [1]},
            {"proxy_list": [None]},
            {"proxy_list": ["10.", 5]},
            {"proxy_list": [""]},
            {"proxy_list": ["  "]},
            {"proxy_list": ["foo"]},
            {"proxy_list": ["10.0.0.0/33"]},
            {"proxy_list": ["300.1.0.0/16"]},
            {"precedence": "REMOTE_ADDR"},
            {"precedence": ("REMOTE_ADDR", 5)},
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                IpWare(**kwargs)

    def test_accepted_configs(self):
        for kwargs in (
            {"proxy_count": 0},
            {"proxy_list": []},
            {"proxy_list": ("10.0.0.1",)},
            {"proxy_list": [" 10.0.0.0/8 ", "2001:db8::/32", "fd00:", "198.84"]},
            {"proxy_count": 2, "proxy_list": ["198.84."]},  # may differ, see TestCountAndList
            {"precedence": ["REMOTE_ADDR"]},
        ):
            with self.subTest(kwargs=kwargs):
                IpWare(**kwargs)

    def test_caller_objects_are_copied(self):
        precedence, proxies = ["REMOTE_ADDR"], ["198.84.193.157"]
        ipw = IpWare(precedence=precedence, proxy_list=proxies)
        precedence.append("HTTP_X_REAL_IP")
        proxies.append("10.")
        self.assertEqual(ipw.engine.precedence, ("REMOTE_ADDR",))
        self.assertEqual(ipw.engine.proxy_list, ["198.84.193.157"])

    def test_empty_precedence_means_defaults(self):
        ipw = IpWare(precedence=())
        self.assertEqual(str(ipw.get_client_ip({"HTTP_X_REAL_IP": "8.8.8.8"})[0]), "8.8.8.8")

    def test_repr(self):
        self.assertEqual(repr(IpWare()), "IpWare(algorithm='auto' -> 'modern')")
        self.assertEqual(repr(IpWare(algorithm="legacy")), "IpWare(algorithm='legacy' -> 'legacy')")


class TestProxyMatchers(unittest.TestCase):
    def test_full_ip_entry_is_exact(self):
        # v3 prefix-matched, so "1.2.3.4" trusted 1.2.3.45 and let it forge the client.
        self.assertEqual(trusted_via("1.2.3.4", "1.2.3.45"), (None, False))
        self.assertEqual(trusted_via("1.2.3.4", "1.2.3.4"), (CLIENT, True))

    def test_ipv4_prefix_respects_octet_boundary(self):
        cases = {
            ("10.1", "10.1.0.1"): True,
            ("10.1", "10.100.0.1"): False,
            ("10.1", "10.10.0.1"): False,
            ("10.1.", "10.1.0.1"): True,
            ("10.1.", "10.10.0.1"): False,
            ("198.84.193", "198.84.193.157"): True,
            ("198.84.19", "198.84.193.157"): False,
        }
        for (entry, hop), trusted in cases.items():
            with self.subTest(entry=entry, hop=hop):
                self.assertEqual(trusted_via(entry, hop), (CLIENT, True) if trusted else (None, False))

    def test_ipv6_entry_spelling_does_not_matter(self):
        for entry in ("2001:db8::5", "2001:DB8::5", "2001:0db8:0000:0000:0000:0000:0000:0005", "2001:db8::5/128"):
            with self.subTest(entry=entry):
                self.assertEqual(trusted_via(entry, "2001:db8::5"), (CLIENT, True))
        self.assertEqual(trusted_via("2001:db8::5", "2001:db8::50"), (None, False))

    def test_ipv6_prefix_respects_group_boundary(self):
        cases = {
            ("2001:db8:", "2001:db8::5"): True,
            ("2001:DB8:", "2001:db8::5"): True,
            ("2001:db8::", "2001:db8::5"): True,  # trailing "::" stays a prefix, as in 4.0.0
            ("2001:db8", "2001:db8::5"): True,
            ("2001:db8", "2001:db80::5"): False,
            ("fe80:", "fe80::1%eth0"): True,
        }
        for (entry, hop), trusted in cases.items():
            with self.subTest(entry=entry, hop=hop):
                self.assertEqual(trusted_via(entry, hop), (CLIENT, True) if trusted else (None, False))

    def test_cidr_matchers(self):
        cases = {
            ("10.0.0.0/8", "10.9.9.9"): True,
            ("10.0.0.5/24", "10.0.0.200"): True,  # host bits allowed
            ("10.0.0.0/8", "11.0.0.1"): False,
            ("2001:db8::/32", "2001:db8:ffff::1"): True,
            ("2001:db8::/32", "2001:db9::1"): False,
            ("fe80::/10", "fe80::1%eth0"): True,
            ("10.0.0.0/8", "2001:db8::1"): False,  # cross-version never matches
        }
        for (entry, hop), trusted in cases.items():
            with self.subTest(entry=entry, hop=hop):
                self.assertEqual(trusted_via(entry, hop), (CLIENT, True) if trusted else (None, False))

    def test_embedded_ipv4_forms_match_as_ipv4(self):
        # Hops are unwrapped to IPv4, so entries in either spelling must still match.
        cases = {
            ("10.0.0.0/8", "::ffff:10.0.0.2"): True,
            ("10.0.0.0/8", "64:ff9b::a00:2"): True,
            ("::ffff:10.0.0.0/104", "10.0.0.2"): True,
            ("64:ff9b::a00:0/104", "10.0.0.2"): True,
            ("::ffff:10.0.0.2", "10.0.0.2"): True,
            ("64:ff9b::a00:2", "::ffff:10.0.0.2"): True,
            ("::ffff:10.0.0.0/104", "11.0.0.2"): False,
        }
        for (entry, hop), trusted in cases.items():
            with self.subTest(entry=entry, hop=hop):
                self.assertEqual(trusted_via(entry, hop), (CLIENT, True) if trusted else (None, False))

    def test_zone_id_hop_matches_exact_entry(self):
        self.assertEqual(trusted_via("fe80::1", "fe80::1%eth0"), (CLIENT, True))


class TestCountAndList(unittest.TestCase):
    """Both may be set and may differ (v3 API): the count is a hop-count
    requirement (minimum, exact when strict); the list pins the position."""

    META: ClassVar[dict[str, str]] = {"HTTP_X_FORWARDED_FOR": "6.6.6.6, 8.8.8.8, 9.9.9.9, 198.84.1.1"}

    def test_list_pins_position_count_is_minimum(self):
        ipw = IpWare(proxy_count=2, proxy_list=["198.84."])
        self.assertEqual(ipw.get_client_ip(self.META), (ip("9.9.9.9"), True))

    def test_count_above_hops_rejects(self):
        ipw = IpWare(proxy_count=4, proxy_list=["198.84."])
        self.assertEqual(ipw.get_client_ip(self.META), (None, False))

    def test_strict_needs_both_exact(self):
        self.assertEqual(IpWare(proxy_count=3, proxy_list=["198.84."]).get_client_ip(self.META, True), (None, False))
        ipw = IpWare(proxy_count=1, proxy_list=["198.84."])
        meta = {"HTTP_X_FORWARDED_FOR": "8.8.8.8, 198.84.1.1"}
        self.assertEqual(ipw.get_client_ip(meta, True), (CLIENT, True))


class TestMetaHandling(unittest.TestCase):
    def test_non_mapping_meta_raises(self):
        for meta in (["REMOTE_ADDR"], "REMOTE_ADDR", 5):
            with self.subTest(meta=meta), self.assertRaises(TypeError):
                IpWare().get_client_ip(meta)

    def test_none_and_empty_meta(self):
        self.assertEqual(IpWare().get_client_ip(None), (None, False))
        self.assertEqual(IpWare().get_client_ip({}), (None, False))

    def test_non_string_keys_are_skipped(self):
        meta = {1: "x", None: "y", ("a",): "z", "REMOTE_ADDR": "8.8.8.8"}
        self.assertEqual(IpWare().get_client_ip(meta), (CLIENT, False))

    def test_dash_spelling_beats_underscore_in_any_order(self):
        pairs = [("x_forwarded_for", "6.6.6.6"), ("x-forwarded-for", "8.8.8.8")]
        for order in (pairs, pairs[::-1]):
            with self.subTest(order=order):
                self.assertEqual(IpWare().get_client_ip(dict(order)), (CLIENT, False))

    def test_underscore_spelling_cannot_forge_through_trusted_proxy(self):
        ipw = IpWare(proxy_list=["10.0.0.0/8"])
        pairs = [("x_forwarded_for", "6.6.6.6, 10.0.0.2"), ("x-forwarded-for", "8.8.8.8, 10.0.0.2")]
        for order in (pairs, pairs[::-1]):
            with self.subTest(order=order):
                self.assertEqual(ipw.get_client_ip(dict(order)), (CLIENT, True))

    def test_conflicting_dash_spellings_are_ignored(self):
        meta = {"X-Forwarded-For": "6.6.6.6", "x-forwarded-for": "8.8.8.8", "REMOTE_ADDR": "9.9.9.9"}
        self.assertEqual(IpWare().get_client_ip(meta), (ip("9.9.9.9"), False))

    def test_agreeing_spellings_resolve(self):
        meta = {"X-Forwarded-For": "8.8.8.8", "x-forwarded-for": "8.8.8.8"}
        self.assertEqual(IpWare().get_client_ip(meta), (CLIENT, False))

    def test_unhashable_values_do_not_crash(self):
        meta = {"x-forwarded-for": ["8.8.8.8"], "X-Forwarded-For": ["8.8.8.8"], "REMOTE_ADDR": "9.9.9.9"}
        self.assertEqual(IpWare().get_client_ip(meta), (ip("9.9.9.9"), False))

    def test_whitespace_only_value_is_absent(self):
        meta = {"HTTP_X_FORWARDED_FOR": " \t\r\n", "REMOTE_ADDR": "8.8.8.8"}
        self.assertEqual(IpWare().get_client_ip(meta), (CLIENT, False))


class TestForwardedQuoting(unittest.TestCase):
    def test_quoted_separators_do_not_split(self):
        cases = {
            'for=10.0.0.1;ext="x,8.8.8.8"': ip("10.0.0.1"),  # no smuggled hop
            'for=8.8.8.8;by="a,b"': CLIENT,
            'for=8.8.8.8;ext="a;for=6.6.6.6"': CLIENT,
            'ext="a\\"b,c";for=8.8.8.8': CLIENT,  # escaped quote inside quoted-string
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(IpWare().get_client_ip({"HTTP_FORWARDED": raw}, strict=True), (expected, False))

    def test_quoted_comma_cannot_fake_proxy_hop(self):
        meta = {"HTTP_FORWARDED": 'for=8.8.4.4;by="_a,9.9.9.9"'}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (None, False))

    def test_unclosed_quote_rejects_the_header(self):
        meta = {"HTTP_FORWARDED": 'for=8.8.8.8, for="6.6.6.6, for=9.9.9.9'}
        self.assertEqual(IpWare().get_client_ip(meta), (None, False))
        self.assertEqual(IpWare().get_client_ip(meta, strict=True), (None, False))

    def test_split_unquoted_helper(self):
        self.assertEqual(split_unquoted("a,b", ","), ["a", "b"])
        self.assertEqual(split_unquoted('a,"b,c",d', ","), ["a", '"b,c"', "d"])
        self.assertEqual(split_unquoted('"a\\",b",c', ","), ['"a\\",b"', "c"])
        self.assertEqual(split_unquoted("", ","), [""])
        self.assertEqual(split_unquoted('a,"b,c', ","), ["a", '"b,c'])  # unchanged helper contract

    def test_unclosed_quote_detection(self):
        self.assertTrue(_has_unclosed_quote('a,"b,c'))
        self.assertTrue(_has_unclosed_quote('a,"b\\"'))  # escaped quote does not close
        self.assertFalse(_has_unclosed_quote('a,"b,c",d'))
        self.assertFalse(_has_unclosed_quote("a,b"))

    def test_split_proxy_chain_rejects_unclosed_quote(self):
        for strict in (False, True):
            with self.subTest(strict=strict):
                self.assertIsNone(split_proxy_chain('9.9.9.9, ", 8.8.8.8', strict))


class TestMalformedQuoting(unittest.TestCase):
    """Malformed quoting in a client-supplied prefix is rejected, not repaired."""

    REAL = "203.0.113.7"  # true client, appended by the edge proxy
    HOP = "198.51.100.10"  # trusted proxy, appended by the inner proxy

    def resolve(self, prefix, strict=False, header="HTTP_X_FORWARDED_FOR", **kw):
        meta = {header: f"{prefix}, {self.REAL}, {self.HOP}"}
        return IpWare(**kw).get_client_ip(meta, strict=strict)

    def test_control_forged_prefix_is_ignored(self):
        self.assertEqual(self.resolve("9.9.9.9", proxy_count=1), (ip(self.REAL), True))
        self.assertEqual(self.resolve("9.9.9.9", proxy_list=[self.HOP]), (ip(self.REAL), True))

    def test_unclosed_quote_proxy_count(self):
        for strict in (False, True):
            with self.subTest(strict=strict):
                self.assertEqual(self.resolve('9.9.9.9, 7.7.7.7, "', strict, proxy_count=1), (None, False))

    def test_unclosed_quote_proxy_list(self):
        prefix = f'9.9.9.9, {self.HOP}, "'
        for strict in (False, True):
            with self.subTest(strict=strict):
                self.assertEqual(self.resolve(prefix, strict, proxy_list=[self.HOP]), (None, False))

    def test_unclosed_quote_rightmost(self):
        self.assertEqual(self.resolve('9.9.9.9, 7.7.7.7, "', proxy_count=1, leftmost=False), (None, False))

    def test_unclosed_quote_forwarded_header(self):
        meta = {"HTTP_FORWARDED": f'for=9.9.9.9, for=7.7.7.7, for=", for={self.REAL}, for="[2001:db8::1]:4711"'}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (None, False))

    def test_falls_back_to_next_header(self):
        meta = {"HTTP_X_FORWARDED_FOR": f'9.9.9.9, ", {self.REAL}', "REMOTE_ADDR": self.REAL}
        self.assertEqual(IpWare().get_client_ip(meta), (ip(self.REAL), False))

    def test_rejected_header_does_not_fall_through(self):
        meta = {"HTTP_X_FORWARDED_FOR": f'", {self.REAL}, {self.HOP}', "HTTP_CLIENT_IP": "9.9.9.9, 7.7.7.7"}
        for strict in (False, True):
            with self.subTest(strict=strict):
                self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta, strict), (None, False))

    def test_strict_junk_does_not_fall_through(self):
        meta = {"HTTP_X_FORWARDED_FOR": f"junk, 8.8.4.4, {self.HOP}", "HTTP_CLIENT_IP": "9.9.9.9, 7.7.7.7"}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta, strict=True), (None, False))
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (ip("8.8.4.4"), True))

    def test_private_client_is_final(self):
        meta = {"HTTP_X_FORWARDED_FOR": f"10.1.2.3, {self.HOP}", "HTTP_CLIENT_IP": "9.9.9.9, 7.7.7.7"}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (ip("10.1.2.3"), True))
        self.assertEqual(IpWare(proxy_list=[self.HOP]).get_client_ip(meta), (ip("10.1.2.3"), True))

    def test_unusable_first_header_does_not_fall_through(self):
        forged = {"Client-IP": f"9.9.9.9, {self.HOP}"}
        metas = {
            "disagreeing spellings": {"x-forwarded-for": "junk", "X-Forwarded-For": f"{self.REAL}, {self.HOP}"},
            "non-text value": {"HTTP_X_FORWARDED_FOR": [f"{self.REAL}, {self.HOP}"]},
            "exact-hit case variant": {"X-FORWARDED-FOR": "6.6.6.6", "X-Forwarded-For": f"{self.REAL}, {self.HOP}"},
            "blank dashed variant": {"X-FORWARDED-FOR": " ", "X-Forwarded-For": f"{self.REAL}, {self.HOP}"},
        }
        for name, meta in metas.items():
            for kw in ({"proxy_count": 1}, {"proxy_list": [self.HOP]}):
                with self.subTest(case=name, **kw):
                    self.assertEqual(IpWare(**kw).get_client_ip({**meta, **forged}), (None, False))

    def test_dashed_spelling_beats_underscore_spelling(self):
        cases = {
            "underscore exact hit": {"X_FORWARDED_FOR": "9.9.9.9, 7.7.7.7"},
            "blank underscore exact hit": {"X_FORWARDED_FOR": " ", "Client-IP": "9.9.9.9, 7.7.7.7"},
        }
        for name, extra in cases.items():
            meta = {**extra, "X-Forwarded-For": f"{self.REAL}, {self.HOP}"}
            for kw in ({"proxy_count": 1}, {"proxy_list": [self.HOP]}):
                with self.subTest(case=name, **kw):
                    self.assertEqual(IpWare(**kw).get_client_ip(meta), (ip(self.REAL), True))

    def test_client_header_cannot_replace_cgi_variable(self):
        cases = [
            ({"remote-addr": "9.9.9.9", "REMOTE_ADDR": self.REAL}, {"precedence": ("REMOTE_ADDR",)}, False),
            (
                {"Remote-Addr": "9.9.9.9", "REMOTE_ADDR": self.REAL},
                {"precedence": ("REMOTE_ADDR",), "proxy_count": 0},
                True,
            ),
            ({"remote-addr": " ", "REMOTE_ADDR": self.REAL}, {}, False),
        ]
        for meta, kw, trusted in cases:
            with self.subTest(meta=meta, **kw):
                self.assertEqual(IpWare(**kw).get_client_ip(meta), (ip(self.REAL), trusted))
        meta = {"Http-X-Forwarded-For": f"9.9.9.9, {self.HOP}", "HTTP_X_FORWARDED_FOR": f"{self.REAL}, {self.HOP}"}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (ip(self.REAL), True))

    def test_dashed_only_cgi_name_is_absent(self):
        meta = {"Remote-Addr": "9.9.9.9", "X-Forwarded-For": "8.8.8.8"}
        self.assertEqual(IpWare().get_client_ip(meta), (CLIENT, False))

    def test_unusable_header_still_skipped_without_proxy_config(self):
        meta = {"x-forwarded-for": "6.6.6.6", "X-Forwarded-For": "7.7.7.7", "REMOTE_ADDR": "8.8.8.8"}
        self.assertEqual(IpWare().get_client_ip(meta), (CLIENT, False))

    def test_empty_hops_keep_their_position(self):
        meta = {"HTTP_X_FORWARDED_FOR": "9.9.9.9, 8.8.4.4, "}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (ip("8.8.4.4"), True))

    def test_lower_header_unused_when_first_is_present(self):
        meta = {"HTTP_X_REAL_IP": "8.8.4.4", "REMOTE_ADDR": f"9.9.9.9, {self.HOP}"}
        ipw = IpWare(precedence=("HTTP_X_REAL_IP", "REMOTE_ADDR"), proxy_count=1)
        self.assertEqual(ipw.get_client_ip(meta), (None, False))

    def test_invalid_hops_keep_their_position(self):
        cases = {
            "HTTP_X_FORWARDED_FOR": "9.9.9.9, 8.8.4.4, unknown",
            "HTTP_FORWARDED": "for=9.9.9.9, for=8.8.4.4, for=_hidden",
        }
        for header, raw in cases.items():
            with self.subTest(header=header):
                # The appended invalid hop is the proxy slot; the client is 8.8.4.4.
                self.assertEqual(IpWare(proxy_count=1).get_client_ip({header: raw}), (ip("8.8.4.4"), True))
        meta = {"HTTP_FORWARDED": "for=9.9.9.9, for=8.8.4.4, proto=https;by=_edge"}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (ip("8.8.4.4"), True))

    def test_invalid_client_slot_is_none(self):
        meta = {"HTTP_X_FORWARDED_FOR": f"9.9.9.9, unknown, {self.HOP}"}
        self.assertEqual(IpWare(proxy_count=1).get_client_ip(meta), (None, False))
        self.assertEqual(IpWare(proxy_list=[self.HOP]).get_client_ip(meta), (None, False))

    def test_invalid_trusted_slot_fails_proxy_list(self):
        meta = {"HTTP_X_FORWARDED_FOR": "9.9.9.9, 8.8.4.4, unknown"}
        self.assertEqual(IpWare(proxy_list=[self.HOP]).get_client_ip(meta), (None, False))

    def test_client_prefix_never_wins(self):
        """With proxy_count=n the answer is never drawn from the client prefix."""
        forged = ["9.9.9.9", "7.7.7.7", "1.1.1.1"]
        tails = ['"', '"\\', '" ', 'x"', '"a""', 'for="', '"[', '"9.9.9.9']
        for n in range(1, 4):
            for k in range(0, 4):
                for tail in tails:
                    prefix = ", ".join([*forged[:k], tail])
                    for strict in (False, True):
                        for leftmost in (True, False):
                            with self.subTest(n=n, prefix=prefix, strict=strict, leftmost=leftmost):
                                hops = [f"198.51.100.{i}" for i in range(1, n + 1)]
                                meta = {"HTTP_X_FORWARDED_FOR": ", ".join([prefix, self.REAL, *hops])}
                                got, _ = IpWare(proxy_count=n, leftmost=leftmost).get_client_ip(meta, strict=strict)
                                self.assertNotIn(str(got), forged)

    def test_split_proxy_chain_empty(self):
        self.assertEqual(split_proxy_chain(""), [])
        self.assertEqual(split_proxy_chain(None), [])


class TestAddressClasses(unittest.TestCase):
    def test_extra_tiers(self):
        cases = {
            "fec0::1": TIER_PRIVATE,  # deprecated site-local; Python calls it global
            "64:ff9b:1::808:808": TIER_PRIVATE,  # RFC 8215 local-use NAT64; Python calls it reserved
            "0.1.2.3": TIER_REJECT,  # "this network"
            "0.255.255.255": TIER_REJECT,
        }
        for address, tier in cases.items():
            with self.subTest(address=address):
                self.assertEqual(ip_tier(ip(address)), tier)

    def test_site_local_does_not_beat_public(self):
        meta = {"HTTP_X_FORWARDED_FOR": "fec0::1, 8.8.8.8"}
        self.assertEqual(IpWare().get_client_ip(meta), (CLIENT, False))

    def test_this_network_never_returned(self):
        self.assertEqual(IpWare().get_client_ip({"REMOTE_ADDR": "0.1.2.3"}), (None, False))

    def test_local_use_nat64_is_a_private_fallback(self):
        meta = {"HTTP_X_FORWARDED_FOR": "64:ff9b:1::808:808", "REMOTE_ADDR": "127.0.0.1"}
        self.assertEqual(IpWare().get_client_ip(meta), (ip("64:ff9b:1::808:808"), False))


class TestLargeInput(unittest.TestCase):
    def test_long_header_is_handled(self):
        raw = ", ".join(["10.0.0.1"] * 20000 + ["8.8.8.8"])
        self.assertEqual(IpWare().get_client_ip({"HTTP_X_FORWARDED_FOR": raw}), (CLIENT, False))


if __name__ == "__main__":
    unittest.main()
