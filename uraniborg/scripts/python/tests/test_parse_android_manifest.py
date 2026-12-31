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

"""Unit tests for parse_android_manifest.py."""

import argparse
import io
import logging
import os
from pathlib import Path
import sys
from typing import Optional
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
    parse_android_manifest.set_up_logging(argparse.Namespace(debug=debug_val))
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

  omitted_root = ElementTree.fromstring(
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
      '  <permission android:name="com.example.OMITTED" />'
      '  <permission android:name="com.example.EMPTY"'
      '   android:protectionLevel="" />'
      '  <permission android:protectionLevel="normal" />'
      '  <permission android:name="" android:protectionLevel="normal" />'
      "</manifest>"
  )
  logger.warning.reset_mock()
  assert parse_android_manifest.parse_permissions(logger, omitted_root) == {
      "normal": {"com.example.OMITTED", "com.example.EMPTY"},
  }
  assert logger.warning.call_count == 2


def _run_main_isolated_logger(monkeypatch: pytest.MonkeyPatch, argv: list[str]):
  """Runs parse_android_manifest.main() without leaking logger handlers."""
  monkeypatch.setattr(sys, "argv", argv)
  mod_logger = logging.getLogger("parse_android_manifest")
  orig_handlers = list(mod_logger.handlers)
  orig_level = mod_logger.level
  mod_logger.handlers.clear()
  try:
    parse_android_manifest.main()
  finally:
    mod_logger.handlers[:] = orig_handlers
    mod_logger.setLevel(orig_level)


def test_main_writes_sorted_csv_and_defaults_protection_level(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
  """Writes alphabetically sorted rows and defaults omitted protectionLevel."""
  manifest = tmp_path / "AndroidManifest.xml"
  manifest.write_text(
      '<?xml version="1.0" encoding="utf-8"?>\n'
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
      '  <permission android:name="com.example.PERM_D" />\n'
      '  <permission android:name="com.example.PERM_B"'
      ' android:protectionLevel="signature|privileged" />\n'
      '  <permission android:name="com.example.PERM_A"'
      ' android:protectionLevel="normal" />\n'
      '  <permission android:name="com.example.PERM_B"'
      ' android:protectionLevel="signature|privileged" />\n'
      '  <permission android:protectionLevel="normal" />\n'
      "</manifest>\n",
      encoding="utf-8",
  )
  out_path = tmp_path / "out.csv"
  _run_main_isolated_logger(
      monkeypatch,
      ["parse_android_manifest.py", "-i", str(manifest), "-o", str(out_path)],
  )

  assert out_path.read_text(encoding="utf-8").splitlines() == [
      "Permission Name,Protection Level",
      "com.example.PERM_A,normal",
      "com.example.PERM_B,signature|privileged",
      "com.example.PERM_D,normal",
  ]


@pytest.mark.parametrize(
    "output_arg,stream_name",
    [
        (None, "stdout"),
        ("stdout", "stdout"),
        ("stderr", "stderr"),
    ],
)
def test_main_does_not_close_stdout_or_stderr(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    output_arg: Optional[str],
    stream_name: str,
):
  """Writes to stdout or stderr without closing the stream."""
  manifest = _sample_manifest(tmp_path)
  buf = io.StringIO()
  monkeypatch.setattr(sys, stream_name, buf)
  argv = ["parse_android_manifest.py", "-i", str(manifest)]
  if output_arg is not None:
    argv.extend(["-o", output_arg])

  _run_main_isolated_logger(monkeypatch, argv)

  assert not buf.closed
  lines = buf.getvalue().splitlines()
  if stream_name == "stderr":
    # StreamHandler also writes INFO log lines to sys.stderr.
    lines = [line for line in lines if not line.startswith("INFO:")]
  assert lines == [
      "Permission Name,Protection Level",
      "com.example.PERM_A,normal",
      "com.example.PERM_B,signature|privileged",
      "com.example.PERM_C,signature|privileged",
  ]


@pytest.mark.parametrize(
    "content,expected_exc",
    [
        (None, FileNotFoundError),
        ("<manifest><unclosed>", ElementTree.ParseError),
    ],
)
def test_main_preserves_existing_output_on_invalid_manifest(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    content: Optional[str],
    expected_exc: type,
):
  """Leaves an existing output file untouched when manifest parsing fails."""
  manifest = tmp_path / "AndroidManifest.xml"
  if content is not None:
    manifest.write_text(content, encoding="utf-8")
  out_path = tmp_path / "out.csv"
  out_path.write_text("existing data\n", encoding="utf-8")

  with pytest.raises(expected_exc):
    _run_main_isolated_logger(
        monkeypatch,
        ["parse_android_manifest.py", "-i", str(manifest), "-o", str(out_path)],
    )

  assert out_path.read_text(encoding="utf-8") == "existing data\n"


if __name__ == "__main__":
  sys.exit(pytest.main([__file__]))
