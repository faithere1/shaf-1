"""Unit tests for core/canonical.py beyond the spec vectors.

JCS samples are copied from RFC 8785 (https://www.rfc-editor.org/rfc/rfc8785.txt):
§3.2.2 / §3.2.3 / §3.2.4 (sample object, sorting test, UTF-8 bytes) and
Appendix B, Table 1 (number serialisation samples).
"""

from __future__ import annotations

import struct
import unittest

from core import canonical as cn


def f64(hex16: str) -> float:
    return struct.unpack(">d", bytes.fromhex(hex16))[0]


# RFC 8785 Appendix B, Table 1. None = must be rejected (NaN / Infinity).
RFC8785_APPENDIX_B = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("7fffffffffffffff", None),
    ("7ff0000000000000", None),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]

# RFC 8785 §3.2.2 input (JSON text) and §3.2.3 / §3.2.4 expected output.
RFC8785_SAMPLE_IN = (
    '{\n  "numbers": [333333333.33333329, 1E30, 4.50,\n'
    '              2e-3, 0.000000000000000000000000001],\n'
    '  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n'
    '  "literals": [null, true, false]\n}'
)
RFC8785_SAMPLE_OUT_HEX = (
    "7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72"
    "75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a"
    "5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31"
    "65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37"
    "5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30"
    "30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d"
).replace(" ", "")

RFC8785_SORT_IN = (
    '{"\\u20ac": "Euro Sign", "\\r": "Carriage Return", '
    '"\\ufb33": "Hebrew Letter Dalet With Dagesh", "1": "One", '
    '"\\ud83d\\ude00": "Emoji: Grinning Face", "\\u0080": "Control", '
    '"\\u00f6": "Latin Small Letter O With Diaeresis"}'
)
RFC8785_SORT_ORDER = ["Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis",
                      "Euro Sign", "Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh"]


class TestJcsRfc8785(unittest.TestCase):
    def test_appendix_b_numbers(self):
        for hx, want in RFC8785_APPENDIX_B:
            with self.subTest(ieee=hx):
                if want is None:
                    with self.assertRaises(cn.ShafError):
                        cn.jcs(f64(hx))
                else:
                    self.assertEqual(cn.jcs(f64(hx)).decode(), want)

    def test_sample_object_bytes(self):
        v = cn.parse_ijson(RFC8785_SAMPLE_IN.encode())
        self.assertEqual(cn.jcs(v).hex(), RFC8785_SAMPLE_OUT_HEX)

    def test_sorting_utf16_code_units(self):
        v = cn.parse_ijson(RFC8785_SORT_IN.encode())
        out = cn.jcs(v).decode("utf-8")
        positions = [out.index('"' + name + '"') for name in RFC8785_SORT_ORDER]
        self.assertEqual(positions, sorted(positions))

    def test_nested_objects_sorted_arrays_kept(self):
        self.assertEqual(cn.jcs({"b": [{"z": 1, "a": 2}, 3], "a": {}}), b'{"a":{},"b":[{"a":2,"z":1},3]}')

    def test_string_escapes(self):
        self.assertEqual(cn.jcs("\x00\x1f\x7f /"), b'"\\u0000\\u001f\x7f\xe2\x80\xa8/"')


class TestIJson(unittest.TestCase):
    BAD = {
        "trailing comma": b'{"a":1,}',
        "duplicate nested": b'{"a":{"x":1,"x":2}}',
        "NaN": b'{"a":NaN}',
        "Infinity": b'{"a":-Infinity}',
        "overflow float": b'{"a":1e400}',
        "overflow int": b'{"a":' + b"9" * 400 + b"}",
        "lone low surrogate": b'["\\udc00"]',
        "lone surrogate key": b'{"\\ud800":1}',
        "invalid utf-8": b'{"a":"\xc3\x28"}',
        "CESU surrogate bytes": b'{"a":"\xed\xa0\x80"}',
        "utf-8 BOM": b'\xef\xbb\xbf{"a":1}',
        "utf-16": '{"a":1}'.encode("utf-16"),
        "control char in string": b'{"a":"x\ny"}',
        "two documents": b'{} {}',
    }

    def test_rejections(self):
        for name, raw in self.BAD.items():
            with self.subTest(name), self.assertRaises(cn.ShafError) as cm:
                cn.parse_ijson(raw)
            self.assertEqual(cm.exception.code, "E_JSON_INVALID")

    def test_surrogate_pair_ok_and_numbers_are_doubles(self):
        v = cn.parse_ijson(b'{"e":"\\ud83d\\ude00","n":9007199254740993,"m":-0}')
        self.assertEqual(v["e"], "\U0001F600")
        self.assertEqual(cn.jcs(v), '{"e":"\U0001F600","m":0,"n":9007199254740992}'.encode())


class TestPathQueryPointer(unittest.TestCase):
    def test_check_order_first_failure_wins(self):
        # step 2 before 3, 3 before 4, 4 before 6, 6 before 7 (§5.3)
        cases = {
            "api/x": "E_PATH_INVALID",
            "/a b": "E_PATH_INVALID",
            "/café": "E_PATH_INVALID",
            "/a/%2F/%G1": "E_PATH_BAD_ESCAPE",
            "/a/%": "E_PATH_BAD_ESCAPE",
            "/a/%4": "E_PATH_BAD_ESCAPE",
            "//..%2e": "E_PATH_ENCODED_FORBIDDEN",
            "/../a//b": "E_PATH_EMPTY_SEGMENT",
            "/a/./b": "E_PATH_DOT_SEGMENT",
            "/a/%ff": "E_PATH_INVALID_UTF8",
            "": "E_PATH_INVALID",
        }
        for p, code in cases.items():
            with self.subTest(p), self.assertRaises(cn.ShafError) as cm:
                cn.parse_path(p)
            self.assertEqual(cm.exception.code, code)

    def test_valid_paths(self):
        self.assertEqual(cn.parse_path("/"), [])
        self.assertEqual(cn.parse_path("/a/"), ["a"])
        self.assertEqual(cn.parse_path("/a/%41"), ["a", "A"])
        with self.assertRaises(cn.ShafError):
            cn.parse_path("/a//")  # only one trailing '/' is removed

    def test_query(self):
        self.assertEqual(cn.parse_query("a=1&&b&c=%20+x&a=2"),
                         [("a", "1"), ("b", ""), ("c", "  x"), ("a", "2")])
        self.assertEqual(cn.parse_query("k=a=b"), [("k", "a=b")])
        self.assertEqual(cn.parse_query(None), [])
        for q, code in {"a=%zz": "E_QUERY_BAD_ESCAPE", "a=%2": "E_QUERY_BAD_ESCAPE",
                        "%ff=1": "E_QUERY_INVALID_UTF8"}.items():
            with self.subTest(q), self.assertRaises(cn.ShafError) as cm:
                cn.parse_query(q)
            self.assertEqual(cm.exception.code, code)

    def test_pointer(self):
        doc = {"a/b": {"m~n": [10, 20]}, "": 5}
        self.assertEqual(cn.resolve_pointer(doc, cn.parse_pointer("/a~1b/m~0n/1")), (True, 20))
        self.assertEqual(cn.resolve_pointer(doc, cn.parse_pointer("/")), (True, 5))
        for p in ("/a~1b/m~0n/01", "/a~1b/m~0n/2", "/a~1b/m~0n/-", "/x", "/a~1b/m~0n/0/z"):
            with self.subTest(p):
                self.assertEqual(cn.resolve_pointer(doc, cn.parse_pointer(p)), (False, None))
        for bad in ("", "a", "/~2", "/a~"):
            with self.subTest(bad), self.assertRaises(ValueError):
                cn.parse_pointer(bad)

    def test_templates(self):
        t = cn.parse_template("/api/{db}/export")
        self.assertEqual(cn.match_template(t, ["api", "x y", "export"]), {"db": "x y"})
        self.assertIsNone(cn.match_template(t, ["api", "x", "Export"]))
        self.assertIsNone(cn.match_template(t, ["api", "x"]))
        for bad in ("api", "/a//b", "/{Db}", "/{a}/{a}", "/x{a}", "/{" + "a" * 33 + "}"):
            with self.subTest(bad), self.assertRaises(ValueError):
                cn.parse_template(bad)


class TestActionParams(unittest.TestCase):
    def test_json_checked_without_body_refs(self):
        with self.assertRaises(cn.ShafError) as cm:
            cn.action_params_object(["query.a"], {}, [], "application/json", b"{bad")
        self.assertEqual(cm.exception.code, "E_JSON_INVALID")

    def test_empty_json_body_not_parsed(self):
        self.assertEqual(cn.action_params_object(["body./a"], {}, [], "application/json", b""),
                         {"body./a": None})

    def test_media_type_detection(self):
        for ct in ("application/json", "Application/JSON ; charset=utf-8", "application/problem+json"):
            self.assertTrue(cn.is_json_media_type(ct), ct)
        for ct in (None, "text/json", "application/jsonx", "application/jsonİ"):
            self.assertFalse(cn.is_json_media_type(ct), ct)

    def test_non_json_without_body_refs_adds_nothing(self):
        self.assertEqual(cn.action_params_object(["query.a"], {}, [("a", "1")], "text/plain", b"x"),
                         {"query.a": "1"})

    def test_absent_null_vs_empty_string(self):
        a = cn.action_params_object(["query.a"], {}, [], None, b"")
        b = cn.action_params_object(["query.a"], {}, [("a", "")], None, b"")
        self.assertNotEqual(cn.action_digest("GET", "/x", a), cn.action_digest("GET", "/x", b))


class TestGrammarAndEncoding(unittest.TestCase):
    def test_grammar_no_normalisation(self):
        for m in ("app:git:read\n", " app:git:read", "App:git:read", "app:git:read:", "app::read",
                  "app:git:reаd", "app:git:réad", None, 5):
            with self.subTest(repr(m)), self.assertRaises(cn.ShafError) as cm:
                cn.check_move(m)
            self.assertEqual(cm.exception.code, "E_GRAMMAR")
        self.assertEqual(cn.check_move(cn.UNMATCHED_MOVE), cn.UNMATCHED_MOVE)

    def test_length_limits(self):
        self.assertEqual(len(cn.lp("x" * 65535)), 65537)
        with self.assertRaises(cn.ShafError) as cm:
            cn.lp("x" * 65536)
        self.assertEqual(cm.exception.code, "E_ENCODING_LENGTH")
        with self.assertRaises(cn.ShafError) as cm:
            cn.lst(["a"] * 65536)
        self.assertEqual(cm.exception.code, "E_ENCODING_LENGTH")
        with self.assertRaises(cn.ShafError) as cm:  # multi-byte: 21846 * 3 bytes > 65535
            cn.lp("€" * 21846)
        self.assertEqual(cm.exception.code, "E_ENCODING_LENGTH")
        with self.assertRaises(cn.ShafError) as cm:
            cn.action_bytes("POST", "/x", {"body./a": "y" * 70000})
        self.assertEqual(cm.exception.code, "E_ENCODING_LENGTH")

    def test_lone_surrogate_refused(self):
        with self.assertRaises(cn.ShafError):
            cn.lp("\ud800")
        with self.assertRaises(cn.ShafError):
            cn.jcs({"a": "\udfff"})

    def test_token_bytes_rejects_bad_types(self):
        good = dict(ver=1, alg="a", kid="k", cid="c", sid="s", state_digest="d", move="m",
                    action_digest="x", nonce="n", iat=1, exp=2, approver="p")
        cn.token_bytes(good)
        for field, bad in (("ver", "1"), ("iat", -1), ("exp", True), ("kid", 3)):
            with self.subTest(field), self.assertRaises(cn.ShafError) as cm:
                cn.token_bytes({**good, field: bad})
            self.assertEqual(cm.exception.code, "E_TOKEN_FORMAT")
        g2 = dict(good)
        del g2["nonce"]
        with self.assertRaises(cn.ShafError):
            cn.token_bytes(g2)

    def test_config_tag_restricted(self):
        with self.assertRaises(cn.ShafError):
            cn.config_signing_input("STATE", b"x")

    def test_state_bytes_is_order_independent_for_r(self):
        a = cn.state_bytes("dev", ["b:b:b", "a:a:a"], ["x:x:x"])
        self.assertEqual(a, cn.state_bytes("dev", ["a:a:a", "b:b:b"], ["x:x:x"]))


if __name__ == "__main__":
    unittest.main()
