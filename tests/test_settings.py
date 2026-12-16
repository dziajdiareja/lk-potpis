"""Settings and memory (M4): the JSON store and its rules. No card, no Qt.

Run: .venv/bin/python -m unittest discover -s tests -t . -v
"""

import json
import tempfile
import unittest
from pathlib import Path

from qessign import batch, resources
from qessign import settings as settingsmod
from qessign.settings import Settings, suffix_problem
from tests.helpers import make_pdf


class Store(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        self.path = self.d / "settings.json"

    def tearDown(self):
        self._tmp.cleanup()

    def test_missing_file_gives_defaults(self):
        s = settingsmod.load(self.path)
        self.assertEqual(s, Settings())
        self.assertEqual(s.suffix, resources.DEFAULT_SUFFIX)
        self.assertEqual((s.location, s.contact), ("", ""))
        self.assertIsNone(s.output_dir())

    def test_round_trip(self):
        s = Settings(suffix="_qes", out_dir=str(self.d), location="Beograd",
                     stamp_visible=False, same_placement=False, name_script="latin", name_case="title")
        s.set_template("Ugovor", "last", (400, 36, 540, 107))
        s.set_template("Prva", 0, (10.123, 20, 150, 91))
        settingsmod.save(s, self.path)
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(raw["schema"], settingsmod.SCHEMA)
        self.assertIn("Beograd", self.path.read_text(encoding="utf-8"))
        back = settingsmod.load(self.path)
        self.assertEqual(back.suffix, "_qes")
        self.assertEqual(back.output_dir(), self.d)
        self.assertEqual((back.name_script, back.name_case), ("latin", "title"))
        self.assertEqual(back.template("Prva"), {"name": "Prva", "page": 0, "box": [10.12, 20.0, 150.0, 91.0]})
        self.assertEqual([t["name"] for t in back.templates], ["Ugovor", "Prva"])
        self.assertFalse(back.stamp_visible or back.same_placement)
        self.assertEqual(list(self.d.glob(".*tmp")), [])

    def test_not_json_is_kept_aside(self):
        self.path.write_text("{oops", encoding="utf-8")
        self.assertEqual(settingsmod.load(self.path), Settings())
        self.assertFalse(self.path.exists())
        self.assertEqual(self.path.with_name("settings.json.bad").read_text(encoding="utf-8"), "{oops")

    def test_wrong_values_fall_back_one_by_one(self):
        self.path.write_text(json.dumps({
            "suffix": "",                         # would sign in place
            "out_dir": 5,
            "reason": "Ugovor",                   # no longer kept: ignored
            "location": ["x"],
            "contact": "ana@example.rs",          # good: kept
            "stamp_visible": "no",
            "same_placement": False,              # good: kept
            "name_script": "cyrillic",            # never offered: falls back
            "name_case": "title",                 # good: kept
            "display_names": {"sha": "a typed name"},   # an old key: ignored
            "templates": [
                {"name": "ok", "page": "last", "box": [1, 2, 3, 4]},
                {"name": "ok", "page": 0, "box": [1, 2, 3, 4]},       # duplicate name
                {"name": "inverted", "page": 0, "box": [3, 2, 1, 4]},
                {"name": "bool page", "page": True, "box": [1, 2, 3, 4]},
                {"name": "negative", "page": -1, "box": [1, 2, 3, 4]},
                {"name": "", "page": 0, "box": [1, 2, 3, 4]},
                {"page": 0, "box": [1, 2, 3, 4]},
                "junk",
            ],
            "unknown_key": 1,
        }), encoding="utf-8")
        s = settingsmod.load(self.path)
        self.assertEqual(s.suffix, resources.DEFAULT_SUFFIX)
        self.assertIsNone(s.out_dir)
        self.assertEqual((s.location, s.contact), ("", "ana@example.rs"))
        self.assertFalse(hasattr(s, "reason"))
        self.assertTrue(s.stamp_visible)
        self.assertFalse(s.same_placement)
        self.assertEqual((s.name_script, s.name_case), ("original", "title"))
        self.assertFalse(hasattr(s, "display_names"))
        self.assertEqual(s.templates, [{"name": "ok", "page": "last", "box": [1.0, 2.0, 3.0, 4.0]}])

    def test_top_level_not_an_object(self):
        self.path.write_text("[1, 2]", encoding="utf-8")
        self.assertEqual(settingsmod.load(self.path), Settings())

    def test_templates_replace_and_remove(self):
        s = Settings()
        s.set_template(" A ", "last", (1, 2, 3, 4))
        s.set_template("A", 2, (5, 6, 7, 8))
        self.assertEqual(s.templates, [{"name": "A", "page": 2, "box": [5.0, 6.0, 7.0, 8.0]}])
        with self.assertRaises(ValueError):
            s.set_template("  ", "last", (1, 2, 3, 4))
        with self.assertRaises(ValueError):
            s.set_template("B", "last", (3, 2, 1, 4))
        s.remove_template("A")
        self.assertEqual(s.templates, [])
        self.assertIsNone(s.template("A"))


class Rules(unittest.TestCase):
    def test_suffix(self):
        self.assertIsNone(suffix_problem("_potpisan"))
        self.assertIsNone(suffix_problem("-signed"))
        self.assertIsNone(suffix_problem("_потписан"))
        for bad in ("", "a/b", "a\\b", "a:b", "x?", " _x", "_x.", "\t", "_" * 41):
            self.assertIsNotNone(suffix_problem(bad), repr(bad))


class NeverInPlace(unittest.TestCase):
    def test_plan_refuses_an_output_that_is_its_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = make_pdf(Path(tmp) / "a.pdf")
            with self.assertRaises(ValueError):
                batch.plan([src], None, "")
            with self.assertRaises(ValueError):
                batch.plan([src], Path(tmp), "")
            self.assertEqual(batch.plan([src], Path(tmp) / "out", "")[0].out, Path(tmp) / "out" / "a.pdf")


if __name__ == "__main__":
    unittest.main()
