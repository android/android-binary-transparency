#!/usr/bin/python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""Unit tests for parse_android_manifest.py.

Known follow-up bugs intentionally NOT triggered by these tests (tracked for a
separate bug-fix change; keep these cases passing until those fixes land):

- main(): calls `prot_level.split("|")`, which raises AttributeError when a
  `<permission>` element omits `android:protectionLevel`.
- main(): calls `ofile.close()` unconditionally, closing `sys.stdout` or
  `sys.stderr` when `-o` is `"stdout"` (the default) or `"stderr"`.
- main(): emits rows from an unsorted dict of sets even though the CLI
  description states the output is alphabetically sorted.
- set_up_logging(): appends a new StreamHandler on every call without checking
  `logger.handlers`.
"""

import argparse
import logging
import os
from pathlib import Path
import sys
from unittest import mock
import xml.etree.ElementTree as ElementTree
import pytest

# Ensure uraniborg/scripts/python is on sys.path.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import parse_android_manifest


@pytest.fixture
def logger() -> logging.Logger:
  return mock.Mock(spec=logging.Logger)


def _sample_manifest(tmp_path: Path) -> Path:
  manifest = tmp_path / "AndroidManifest.xml"
  manifest.write_text(
      '<?xml version="1.0" encoding="utf-8"?>\n'
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
      '  <permission android:name="com.example.PERM_A"'
      ' android:protectionLevel="normal" />\n'
      '  <permission android:name="com.example.PERM_B"'
      ' android:protectionLevel="signature|privileged" />\n'
      '  <permission android:name="com.example.PERM_A"'
      ' android:protectionLevel="normal" />\n'
      '  <permission android:name="com.example.PERM_C"'
      ' android:protectionLevel="signature|privileged" />\n'
      "</manifest>\n",
      encoding="utf-8",
  )
  return manifest


def test_parse_arguments(monkeypatch: pytest.MonkeyPatch):
  """Parses required -i/--input plus optional -o/--output and -D/--debug."""
  monkeypatch.setattr(
      sys, "argv", ["parse_android_manifest.py", "-i", "AndroidManifest.xml"]
  )
  args = parse_android_manifest.parse_arguments()
  assert args.input == "AndroidManifest.xml"
  assert args.output == "stdout"
  assert args.debug is None

  monkeypatch.setattr(
      sys,
      "argv",
      [
          "parse_android_manifest.py",
          "--input",
          "a.xml",
          "-o",
          "out.csv",
          "-DD",
      ],
  )
  args = parse_android_manifest.parse_arguments()
  assert args.input == "a.xml"
  assert args.output == "out.csv"
  assert args.debug == 2

  monkeypatch.setattr(sys, "argv", ["parse_android_manifest.py"])
  with pytest.raises(SystemExit) as excinfo:
    parse_android_manifest.parse_arguments()
  assert excinfo.value.code == 2


@pytest.mark.parametrize(
    "debug_val,expected_level", [(None, logging.INFO), (1, logging.DEBUG)]
)
def test_set_up_logging_levels(debug_val, expected_level: int):
  """Configures INFO by default and DEBUG when -D is supplied."""
  mod_logger = logging.getLogger("parse_android_manifest")
  orig_handlers = list(mod_logger.handlers)
  orig_level = mod_logger.level
  mod_logger.handlers.clear()
  try:
    result = parse_android_manifest.set_up_logging(
        argparse.Namespace(debug=debug_val)
    )
    assert result is mod_logger
    assert result.level == expected_level
    assert len(result.handlers) == 1
  finally:
    mod_logger.handlers[:] = orig_handlers
    mod_logger.setLevel(orig_level)


def test_get_output_file(logger: logging.Logger, tmp_path: Path):
  """Returns stdout, stderr, or an opened writable file for a path."""
  assert (
      parse_android_manifest.get_output_file(
          argparse.Namespace(output="stdout"), logger
      )
      is sys.stdout
  )
  assert (
      parse_android_manifest.get_output_file(
          argparse.Namespace(output=""), logger
      )
      is sys.stdout
  )
  assert (
      parse_android_manifest.get_output_file(
          argparse.Namespace(output="stderr"), logger
      )
      is sys.stderr
  )

  out_path = tmp_path / "perms.csv"
  handle = parse_android_manifest.get_output_file(
      argparse.Namespace(output=str(out_path)), logger
  )
  try:
    handle.write("ok\n")
  finally:
    handle.close()
  assert out_path.read_text(encoding="utf-8") == "ok\n"


def test_parse_xml(logger: logging.Logger, tmp_path: Path):
  """Parses a valid manifest and raises on malformed or missing input."""
  manifest = _sample_manifest(tmp_path)
  root = parse_android_manifest.parse_xml(
      argparse.Namespace(input=str(manifest)), logger
  )
  assert root.tag == "manifest"

  bad = tmp_path / "bad.xml"
  bad.write_text("<manifest><unclosed>", encoding="utf-8")
  with pytest.raises(ElementTree.ParseError):
    parse_android_manifest.parse_xml(argparse.Namespace(input=str(bad)), logger)

  with pytest.raises(FileNotFoundError):
    parse_android_manifest.parse_xml(
        argparse.Namespace(input=str(tmp_path / "missing.xml")), logger
    )


def test_parse_permissions(logger: logging.Logger, tmp_path: Path):
  """Groups and deduplicates permissions by android:protectionLevel."""
  manifest = _sample_manifest(tmp_path)
  root = ElementTree.parse(str(manifest)).getroot()
  assert parse_android_manifest.parse_permissions(logger, root) == {
      "normal": {"com.example.PERM_A"},
      "signature|privileged": {"com.example.PERM_B", "com.example.PERM_C"},
  }

  empty_root = ElementTree.fromstring("<manifest />")
  assert parse_android_manifest.parse_permissions(logger, empty_root) == {}


def test_main_writes_csv_to_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
  """Runs main() end-to-end writing CSV rows to an explicit output file."""
  # TODO(follow-up): Add tests for omitted protectionLevel, -o stdout/stderr,
  # and alphabetical output ordering once the corresponding bugs are fixed.
  manifest = _sample_manifest(tmp_path)
  out_path = tmp_path / "out.csv"
  monkeypatch.setattr(
      sys,
      "argv",
      ["parse_android_manifest.py", "-i", str(manifest), "-o", str(out_path)],
  )
  mod_logger = logging.getLogger("parse_android_manifest")
  orig_handlers = list(mod_logger.handlers)
  orig_level = mod_logger.level
  mod_logger.handlers.clear()
  try:
    parse_android_manifest.main()
  finally:
    mod_logger.handlers[:] = orig_handlers
    mod_logger.setLevel(orig_level)

  lines = out_path.read_text(encoding="utf-8").splitlines()
  assert lines[0] == "Permission Name,Protection Level"
  assert set(lines[1:]) == {
      "com.example.PERM_A,normal",
      "com.example.PERM_B,signature|privileged",
      "com.example.PERM_C,signature|privileged",
  }


if __name__ == "__main__":
  sys.exit(pytest.main([__file__]))
