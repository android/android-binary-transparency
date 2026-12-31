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

"""Unit tests for automate_observation.py CLI parsing and multi-device prefetch latch."""

import argparse
import contextlib
import io
import json
import logging
import os
from pathlib import Path
import sys
import tarfile
import types
from unittest import mock
import zlib
import pytest

# Ensure uraniborg/scripts/python is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import automate_observation
import inclusion_proof_check
import syscall_wrapper


def _make_mock_device(serial: str):
  dev = mock.Mock()
  dev.serial_number = serial
  dev.unauthorized = False
  return dev


def test_parse_arguments_defaults_and_validation(
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies default flag values and --verifier_path requirement."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "--perform_inclusion_proof_check",
          "--verifier_path=/path/to/verifier",
      ],
  )
  args = automate_observation.parse_arguments()
  assert args.perform_inclusion_proof_check is True
  assert args.verifier_path == "/path/to/verifier"
  assert args.cache_dir is None
  assert (
      args.cache_prefetch_concurrency
      == inclusion_proof_check.DEFAULT_PREFETCH_CONCURRENCY
  )
  assert (
      args.cache_prefetch_timeout
      == inclusion_proof_check.DEFAULT_PREFETCH_TIMEOUT
  )
  assert args.no_prefetch is False
  assert args.pull_preinstalled_apks_only is False
  assert args.check_preinstalled_only is False

  # Missing --verifier_path when --perform_inclusion_proof_check is set should error
  monkeypatch.setattr(
      sys,
      "argv",
      ["automate_observation.py", "--perform_inclusion_proof_check"],
  )
  with pytest.raises(SystemExit) as excinfo:
    automate_observation.parse_arguments()
  assert excinfo.value.code == 2


def test_parse_arguments_no_args_defaults(monkeypatch: pytest.MonkeyPatch):
  """Verifies default values when no CLI arguments are provided."""
  monkeypatch.setattr(sys, "argv", ["automate_observation.py"])
  args = automate_observation.parse_arguments()
  assert args.hubble is None
  assert args.output == os.path.join(os.getcwd(), "results")
  assert args.debug is None
  assert args.pull_all_apks is None
  assert args.perform_inclusion_proof_check is False
  assert args.verifier_path is None


def test_parse_arguments_hubble(monkeypatch: pytest.MonkeyPatch):
  """Verifies parsing of the -H / --hubble argument."""
  monkeypatch.setattr(
      sys, "argv", ["automate_observation.py", "-H", "/path/to/hubble.apk"]
  )
  args = automate_observation.parse_arguments()
  assert args.hubble == "/path/to/hubble.apk"


def test_parse_arguments_output(monkeypatch: pytest.MonkeyPatch):
  """Verifies parsing of the -o / --output argument."""
  monkeypatch.setattr(
      sys, "argv", ["automate_observation.py", "-o", "/custom/results"]
  )
  args = automate_observation.parse_arguments()
  assert args.output == "/custom/results"


def test_parse_arguments_debug(monkeypatch: pytest.MonkeyPatch):
  """Verifies parsing of the -D / --debug argument."""
  monkeypatch.setattr(sys, "argv", ["automate_observation.py", "-D"])
  args = automate_observation.parse_arguments()
  assert args.debug == 1


@mock.patch("automate_observation.os.path.isfile", return_value=True)
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.is_xiaomi_phone")
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check", return_value=True)
@mock.patch("inclusion_proof_check.prefetch_log_entries")
def test_multi_device_prefetch_latch_and_retry(
    mock_prefetch: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_isfile: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies once-across-devices latch: retries on failure, latches on success."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--perform_inclusion_proof_check",
          "--verifier_path=/path/to/verifier",
          "--cache_dir=/custom/cache",
          "--cache_prefetch_concurrency=24",
          "--cache_prefetch_timeout=1200",
      ],
  )

  # 3 connected devices
  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
      _make_mock_device("DEV3"),
  ]

  mock_is_installed.return_value = False
  mock_is_xiaomi.return_value = False
  mock_install.return_value = True
  mock_launch.return_value = True
  mock_wait_results.return_value = "/sdcard/hubble/results"
  mock_extract_results.side_effect = [
      "/tmp/out/DEV1",
      "/tmp/out/DEV2",
      "/tmp/out/DEV3",
  ]

  # DEV1 prefetch fails (returns False) -> DEV2 retries and succeeds (returns True) -> DEV3 skips prefetch
  mock_prefetch.side_effect = [False, True]

  automate_observation.main()

  # prefetch_log_entries called only twice (DEV1 failed, DEV2 succeeded, DEV3 skipped)
  assert mock_prefetch.call_count == 2
  _, kwargs_prefetch = mock_prefetch.call_args_list[0]
  assert kwargs_prefetch["cache_dir"] == "/custom/cache"
  assert kwargs_prefetch["concurrency"] == 24
  assert kwargs_prefetch["timeout"] == 1200

  # perform_inclusion_proof_check called for all 3 devices with prefetch=False
  assert mock_perform_check.call_count == 3
  for call in mock_perform_check.call_args_list:
    assert call.kwargs["prefetch"] is False
    assert call.kwargs["cache_dir"] == "/custom/cache"
    assert call.kwargs["timeout"] == 1200


@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.is_xiaomi_phone")
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check", return_value=True)
@mock.patch("inclusion_proof_check.prefetch_log_entries", return_value=True)
def test_multi_device_skips_prefetch_when_packages_file_missing(
    mock_prefetch: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies prefetch is not fired on DEV1 if packages.txt is missing, and defaults apply."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--perform_inclusion_proof_check",
          "--verifier_path=/path/to/verifier",
      ],
  )

  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
  ]

  mock_is_installed.return_value = False
  mock_is_xiaomi.return_value = False
  mock_install.return_value = True
  mock_launch.return_value = True
  mock_wait_results.return_value = "/sdcard/hubble/results"
  mock_extract_results.side_effect = ["/tmp/out/DEV1", "/tmp/out/DEV2"]

  # DEV1 packages.txt missing -> False; DEV2 packages.txt exists -> True
  with mock.patch(
      "automate_observation.os.path.isfile", side_effect=[False, True]
  ):
    automate_observation.main()

  # Only called once (on DEV2), and concurrency defaulted to DEFAULT_PREFETCH_CONCURRENCY
  assert mock_prefetch.call_count == 1
  _, kwargs_prefetch = mock_prefetch.call_args_list[0]
  assert (
      kwargs_prefetch["concurrency"]
      == inclusion_proof_check.DEFAULT_PREFETCH_CONCURRENCY
  )
  assert kwargs_prefetch["cache_dir"] is None
  assert mock_perform_check.call_count == 2


@mock.patch("automate_observation.os.path.isfile", return_value=True)
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.is_xiaomi_phone")
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check", return_value=True)
@mock.patch("inclusion_proof_check.prefetch_log_entries")
def test_multi_device_no_prefetch_flag_disables_all_prefetches(
    mock_prefetch: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_isfile: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies --no_prefetch flag disables prefetch across all devices."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--perform_inclusion_proof_check",
          "--verifier_path=/path/to/verifier",
          "--no_prefetch",
      ],
  )

  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
  ]

  mock_is_installed.return_value = False
  mock_is_xiaomi.return_value = False
  mock_install.return_value = True
  mock_launch.return_value = True
  mock_wait_results.return_value = "/sdcard/hubble/results"
  mock_extract_results.side_effect = ["/tmp/out/DEV1", "/tmp/out/DEV2"]

  automate_observation.main()

  mock_prefetch.assert_not_called()
  assert mock_perform_check.call_count == 2
  assert mock_perform_check.call_args_list[0].kwargs["prefetch"] is False
  assert mock_perform_check.call_args_list[1].kwargs["prefetch"] is False


def test_parse_arguments_preinstalled_flags(
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies --pull-preinstalled-apks-only and --check_preinstalled_only."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "--pull-preinstalled-apks-only",
          "--perform_inclusion_proof_check",
          "--check_preinstalled_only",
          "--verifier_path=/path/to/verifier",
      ],
  )
  args = automate_observation.parse_arguments()
  assert args.pull_preinstalled_apks_only is True
  assert args.check_preinstalled_only is True


def test_extract_apks_from_preinstalled_packages(tmp_path: Path):
  """Verifies extract_apks_from_device uses explicit preinstalled_only intent."""
  preinstall_file = tmp_path / "preinstalled_packages.txt"
  preinstall_file.write_text(json.dumps({
      "version": "2.2.0",
      "totalPreinstalledPackages": 1,
      "preinstalledPackages": [{
          "name": "com.android.settings",
          "installLocation": "/system/priv-app/Settings/Settings.apk",
      }],
  }))

  mock_adb = mock.Mock()
  mock_adb.pull.return_value = True
  logger = mock.Mock()

  apks_out = str(tmp_path / "apks")
  failed = automate_observation.extract_apks_from_device(
      mock_adb,
      str(preinstall_file),
      apks_out,
      logger,
      preinstalled_only=True,
  )
  assert failed == {}
  mock_adb.pull.assert_called_once()

  # Verify an empty "packages": [] does NOT fall through to "preinstalledPackages"
  empty_packages_file = tmp_path / "packages.txt"
  empty_packages_file.write_text(json.dumps({
      "version": "2.2.0",
      "packages": [],
      "preinstalledPackages": [{
          "name": "com.android.settings",
          "installLocation": "/system/priv-app/Settings/Settings.apk",
      }],
  }))
  mock_adb.pull.reset_mock()
  failed_empty = automate_observation.extract_apks_from_device(
      mock_adb,
      str(empty_packages_file),
      apks_out,
      logger,
      preinstalled_only=False,
  )
  assert failed_empty == {}
  mock_adb.pull.assert_not_called()


@mock.patch("automate_observation.os.path.isfile", return_value=True)
@mock.patch("automate_observation.os.path.exists", return_value=True)
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.is_xiaomi_phone")
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check", return_value=True)
@mock.patch("inclusion_proof_check.prefetch_log_entries", return_value=True)
def test_main_pull_preinstalled_apks_only_and_check_preinstalled_only(
    mock_prefetch: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_exists: mock.MagicMock,
    mock_isfile: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies --pull-preinstalled-apks-only and --check_preinstalled_only execution paths."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--pull-preinstalled-apks-only",
          "--perform_inclusion_proof_check",
          "--check_preinstalled_only",
          "--verifier_path=/path/to/verifier",
      ],
  )
  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [_make_mock_device("DEV1")]
  mock_is_installed.return_value = False
  mock_is_xiaomi.return_value = False
  mock_install.return_value = True
  mock_launch.return_value = True
  mock_wait_results.return_value = "/sdcard/hubble/results"
  mock_extract_results.return_value = "/tmp/out/DEV1"

  automate_observation.main()

  mock_extract_results.assert_called_once()
  assert mock_extract_results.call_args[0][4] is True  # extract_apks
  assert mock_extract_results.call_args.kwargs["pull_preinstalled_only"] is True

  mock_perform_check.assert_called_once()
  checked_file = mock_perform_check.call_args[0][1]
  assert checked_file.endswith("preinstalled_packages.txt")


@mock.patch("automate_observation.os.path.isfile", return_value=False)
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.is_xiaomi_phone")
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check")
@mock.patch("inclusion_proof_check.prefetch_log_entries")
def test_main_check_preinstalled_only_fails_loudly_when_file_missing(
    mock_prefetch: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_isfile: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies --check_preinstalled_only fails loudly instead of falling back to packages.txt."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--perform_inclusion_proof_check",
          "--check_preinstalled_only",
          "--verifier_path=/path/to/verifier",
      ],
  )
  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [_make_mock_device("DEV1")]
  mock_is_installed.return_value = False
  mock_is_xiaomi.return_value = False
  mock_install.return_value = True
  mock_launch.return_value = True
  mock_wait_results.return_value = "/sdcard/hubble/results"
  mock_extract_results.return_value = "/tmp/out/DEV1"

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()
  assert exc_info.value.code == 1

  mock_prefetch.assert_not_called()
  mock_perform_check.assert_not_called()


@mock.patch("automate_observation.extract_apks_from_device")
def test_classify_dir_pull_preinstalled_only_fails_loudly_when_file_missing(
    mock_extract_apks: mock.MagicMock, tmp_path: Path
):
  """Verifies classify_dir_using_build_fingerprint fails loudly if preinstalled_packages.txt is absent."""
  build_json_content = json.dumps({
      "version": "2.0.1",
      "buildInfo": [{"fingerprint": "google/lynx/lynx:15/BP1A/123:user/release-keys"}],
  })
  staging_dir = tmp_path / "staging"
  staging_dir.mkdir()

  def fake_pull(src, dst):
    if src.endswith("build.txt"):
      Path(dst).write_text(build_json_content)
      return True
    # Simulate Hubble < 2.1.0 pull: creates results/packages.txt, NOT preinstalled_packages.txt
    res_dir = Path(dst) / "results"
    res_dir.mkdir(parents=True, exist_ok=True)
    (res_dir / "packages.txt").write_text(json.dumps({"packages": []}))
    return True

  mock_adb = mock.Mock()
  mock_adb.pull.side_effect = fake_pull
  logger = mock.Mock()

  result_dir = automate_observation.classify_dir_using_build_fingerprint(
      mock_adb,
      "/sdcard/hubble/results",
      str(tmp_path),
      extract_apks=True,
      logger=logger,
      pull_preinstalled_only=True,
      tmp_dir=str(staging_dir),
  )

  assert result_dir is None
  assert (staging_dir / "device_build.txt").is_file()
  logger.error.assert_called_once()
  mock_extract_apks.assert_not_called()


@mock.patch("automate_observation.os.path.isfile", return_value=True)
@mock.patch("automate_observation.set_up_logging")
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.is_xiaomi_phone")
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check")
@mock.patch("inclusion_proof_check.prefetch_log_entries", return_value=True)
def test_main_multi_device_verification_failure_partial_success_and_exit_code(
    mock_prefetch: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_set_up_logging: mock.MagicMock,
    mock_isfile: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies PARTIAL SUCCESS vs SUCCESS logging and sys.exit(1) when verification fails on one device."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--perform_inclusion_proof_check",
          "--verifier_path=/path/to/verifier",
      ],
  )
  mock_logger = mock.Mock()
  mock_set_up_logging.return_value = mock_logger

  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
  ]

  mock_is_installed.return_value = False
  mock_is_xiaomi.return_value = False
  mock_install.return_value = True
  mock_launch.return_value = True
  mock_wait_results.return_value = "/sdcard/hubble/results"
  mock_extract_results.side_effect = ["/tmp/out/DEV1", "/tmp/out/DEV2"]

  # DEV1 fails inclusion proof verification, DEV2 succeeds
  mock_perform_check.side_effect = [False, True]

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()
  assert exc_info.value.code == 1

  assert mock_perform_check.call_count == 2
  assert mock_extract_selinux.call_count == 2

  mock_logger.warning.assert_any_call(
      "PARTIAL SUCCESS: Hubble data collection succeeded on connected "
      "device %s, but inclusion proof verification failed (exiting 1).",
      "DEV1",
  )
  mock_logger.info.assert_any_call(
      "SUCCESS! Hubble was successfully deployed and executed on "
      "connected device %s.",
      "DEV2",
  )
  mock_logger.info.assert_any_call(
      "Hubble output files can be found at: %s", "/tmp/out/DEV1"
  )
  mock_logger.info.assert_any_call(
      "Hubble output files can be found at: %s", "/tmp/out/DEV2"
  )


@mock.patch("automate_observation.set_up_logging")
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results")
@mock.patch("automate_observation.launch_hubble")
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble")
@mock.patch("automate_observation.remove_previous_installation")
@mock.patch("automate_observation.is_xiaomi_phone", return_value=False)
@mock.patch("automate_observation.is_hubble_installed")
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
def test_main_multi_device_error_isolation_across_stages(
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_is_installed: mock.MagicMock,
    mock_is_xiaomi: mock.MagicMock,
    mock_remove_prev: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_set_up_logging: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies per-device failures in main() isolate cleanly and continue to remaining devices."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
      ],
  )
  mock_logger = mock.Mock()
  mock_set_up_logging.return_value = mock_logger

  dev_unauth = _make_mock_device("DEV_UNAUTH")
  dev_unauth.unauthorized = True
  dev_uninstall_fail = _make_mock_device("DEV_UNINSTALL_FAIL")
  dev_install_fail = _make_mock_device("DEV_INSTALL_FAIL")
  dev_install_rc_fail = _make_mock_device("DEV_INSTALL_RC_FAIL")
  dev_launch_fail = _make_mock_device("DEV_LAUNCH_FAIL")
  dev_wait_fail = _make_mock_device("DEV_WAIT_FAIL")
  dev_extract_fail = _make_mock_device("DEV_EXTRACT_FAIL")
  dev_ok = _make_mock_device("DEV_OK")

  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [
      dev_unauth,
      dev_uninstall_fail,
      dev_install_fail,
      dev_install_rc_fail,
      dev_launch_fail,
      dev_wait_fail,
      dev_extract_fail,
      dev_ok,
  ]

  def make_adb_wrapper(serial: str, _logger):
    wrapper = mock.Mock()
    wrapper.serial_number = serial
    wrapper.error_message = ""
    return wrapper

  mock_adb_wrapper_cls.side_effect = make_adb_wrapper

  # 7 authorized devices reach is_hubble_installed:
  # DEV_UNINSTALL_FAIL (True -> remove fails),
  # DEV_INSTALL_FAIL..DEV_EXTRACT_FAIL (False),
  # DEV_OK (True -> remove succeeds)
  mock_is_installed.side_effect = [
      True,
      False,
      False,
      False,
      False,
      False,
      True,
  ]
  mock_remove_prev.side_effect = [False, True]

  # 6 devices reach install_hubble:
  # - DEV_INSTALL_FAIL fails via output line
  # - DEV_INSTALL_RC_FAIL fails via adb.install return code (verifies per-device adb_wrapper.error_message isolation)
  # - remaining 4 succeed
  def fake_install(adb_wrapper, _args, _logger):
    if adb_wrapper.serial_number == "DEV_INSTALL_FAIL":
      adb_wrapper.error_message = "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]"
      return False
    if adb_wrapper.serial_number == "DEV_INSTALL_RC_FAIL":
      adb_wrapper.error_message = "adb: failed to install: device offline"
      return False
    return True

  mock_install.side_effect = fake_install

  # 4 devices reach launch_hubble: DEV_LAUNCH_FAIL fails (setting adb_wrapper.error_message), remaining 3 succeed
  def fake_launch(adb_wrapper):
    if adb_wrapper.serial_number == "DEV_LAUNCH_FAIL":
      adb_wrapper.error_message = "Error: Activity class does not exist"
      return False
    return True

  mock_launch.side_effect = fake_launch

  # 3 devices reach wait_for_results: DEV_WAIT_FAIL returns None, remaining 2 succeed
  mock_wait_results.side_effect = [None, "/sdcard/res", "/sdcard/res"]

  # 2 devices reach extract_results_and_apks: DEV_EXTRACT_FAIL returns None, DEV_OK succeeds
  mock_extract_results.side_effect = [None, "/tmp/out/DEV_OK"]

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()
  assert exc_info.value.code == 1

  # Verify exact call counts at each pipeline stage (ensuring all side_effects were consumed)
  assert mock_adb_wrapper_cls.call_count == 7
  assert mock_is_installed.call_count == 7
  assert mock_remove_prev.call_count == 2
  assert mock_install.call_count == 6
  assert mock_clear_logcat.call_count == 4
  assert mock_launch.call_count == 4
  assert mock_wait_results.call_count == 3
  assert mock_extract_results.call_count == 2
  assert "tmp_dir" in mock_extract_results.call_args.kwargs
  assert mock_extract_selinux.call_count == 1
  assert mock_extract_selinux.call_args[0][1] == "/tmp/out/DEV_OK"

  # Verify error logging for each isolated device failure with concrete error messages
  mock_logger.error.assert_any_call(
      "Please authorize device with serial number %s for ADB via device GUI.",
      "DEV_UNAUTH",
  )
  mock_logger.error.assert_any_call(
      "Failed to remove previous Hubble installation."
  )
  mock_logger.error.assert_any_call(
      "Error installing Hubble: %s",
      "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]",
  )
  mock_logger.error.assert_any_call(
      "Error installing Hubble: %s",
      "adb: failed to install: device offline",
  )
  mock_logger.error.assert_any_call(
      "Failed to launch Hubble: %s",
      "Error: Activity class does not exist",
  )
  mock_logger.error.assert_any_call(
      "Failed to obtain results from Hubble execution."
  )
  mock_logger.error.assert_any_call(
      "Failed to extract results from target device (%s).",
      "DEV_EXTRACT_FAIL",
  )

  # Verify all 7 failed devices appear in the final summary with FAILED lines
  for failed_serial in [
      "DEV_UNAUTH",
      "DEV_UNINSTALL_FAIL",
      "DEV_INSTALL_FAIL",
      "DEV_INSTALL_RC_FAIL",
      "DEV_LAUNCH_FAIL",
      "DEV_WAIT_FAIL",
      "DEV_EXTRACT_FAIL",
  ]:
    mock_logger.error.assert_any_call(
        "FAILED: Hubble data collection failed on connected device %s "
        "(exiting 1).",
        failed_serial,
    )

  # Only DEV_OK should reach final SUCCESS logging
  mock_logger.info.assert_any_call(
      "SUCCESS! Hubble was successfully deployed and executed on "
      "connected device %s.",
      "DEV_OK",
  )
  mock_logger.info.assert_any_call(
      "Hubble output files can be found at: %s", "/tmp/out/DEV_OK"
  )


def test_install_hubble_propagates_failure_line_to_error_message(
    tmp_path: Path,
):
  """Verifies install_hubble sets adb_wrapper.error_message on all failure paths without mutating shared args."""
  apk_file = tmp_path / "hubble.apk"
  apk_file.write_text("dummy apk")
  logger = mock.Mock()

  # 1. Output line containing "fail" when adb.install() returns True
  args = argparse.Namespace(hubble=str(apk_file))

  mock_adb_1 = mock.Mock()
  mock_adb_1.error_message = ""
  mock_adb_1.install.return_value = True
  mock_adb_1.get_result.return_value = [
      "Performing Streamed Install",
      "Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]\n",
  ]

  assert automate_observation.install_hubble(mock_adb_1, args, logger) is False
  assert (
      mock_adb_1.error_message == "Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]"
  )
  assert not hasattr(args, "error_message")

  # 2. Second device whose adb.install() returns False does NOT inherit device 1's error_message
  mock_adb_2 = mock.Mock()
  mock_adb_2.error_message = ""
  mock_adb_2.install.return_value = False
  assert automate_observation.install_hubble(mock_adb_2, args, logger) is False
  assert mock_adb_2.error_message == "adb install failed"
  assert not hasattr(args, "error_message")

  # 3. Missing APK path and directory APK path populate adb_wrapper.error_message
  args.hubble = str(tmp_path / "nonexistent.apk")
  mock_adb_3 = mock.Mock()
  mock_adb_3.error_message = ""
  assert automate_observation.install_hubble(mock_adb_3, args, logger) is False
  assert "does not exist!" in mock_adb_3.error_message

  args.hubble = str(tmp_path)
  mock_adb_4 = mock.Mock()
  mock_adb_4.error_message = ""
  assert automate_observation.install_hubble(mock_adb_4, args, logger) is False
  assert "is not a file" in mock_adb_4.error_message


def test_extract_apks_from_device_retry_via_tmp_and_failure_cleanup(
    tmp_path: Path,
):
  """Verifies direct pull, /data/local/tmp retry fallback, rm cleanup, and rmdir on failure."""
  packages_file = tmp_path / "packages.txt"
  packages_file.write_text(
      json.dumps({
          "version": "2.2.0",
          "packages": [
              {
                  "name": "com.app.direct_ok",
                  "installLocation": "/data/app/direct_ok/base.apk",
              },
              {
                  "name": "com.app.retry_ok",
                  "installLocation": "/data/app/retry_ok/retry_ok.apk",
              },
              {
                  "name": "com.app.cp_fail",
                  "installLocation": "/data/app/cp_fail/cp_fail.apk",
              },
              {
                  "name": "com.app.retry_pull_fail",
                  "installLocation": "/data/app/retry_pull_fail/pull_fail.apk",
              },
          ],
      })
  )

  mock_adb = mock.Mock()

  def fake_pull(src: str, dst: str) -> bool:
    if src == "/data/app/direct_ok/base.apk":
      return True
    if src == "/data/local/tmp/retry_ok.apk":
      return True
    return False

  def fake_shell(cmd: list[str]) -> bool:
    if cmd == ["cp", "/data/app/cp_fail/cp_fail.apk", "/data/local/tmp"]:
      return False
    return True

  mock_adb.pull.side_effect = fake_pull
  mock_adb.shell.side_effect = fake_shell
  logger = mock.Mock()

  apks_dir = tmp_path / "apks"
  failed = automate_observation.extract_apks_from_device(
      mock_adb,
      str(packages_file),
      str(apks_dir),
      logger,
      preinstalled_only=False,
  )

  assert failed == {
      "com.app.cp_fail": "/data/app/cp_fail/cp_fail.apk",
      "com.app.retry_pull_fail": "/data/app/retry_pull_fail/pull_fail.apk",
  }

  # Successful packages keep their target directories; failed ones are cleaned up via os.rmdir
  assert (apks_dir / "com.app.direct_ok").is_dir()
  assert (apks_dir / "com.app.retry_ok").is_dir()
  assert not (apks_dir / "com.app.cp_fail").exists()
  assert not (apks_dir / "com.app.retry_pull_fail").exists()

  # Verify cp and rm shell invocations for the retried packages
  mock_adb.shell.assert_any_call(
      ["cp", "/data/app/retry_ok/retry_ok.apk", "/data/local/tmp"]
  )
  mock_adb.shell.assert_any_call(["rm", "/data/local/tmp/retry_ok.apk"])
  mock_adb.shell.assert_any_call(
      ["cp", "/data/app/cp_fail/cp_fail.apk", "/data/local/tmp"]
  )
  mock_adb.shell.assert_any_call(
      ["cp", "/data/app/retry_pull_fail/pull_fail.apk", "/data/local/tmp"]
  )


def test_extract_apks_from_device_input_validation_edge_cases(tmp_path: Path):
  """Verifies extract_apks_from_device handles invalid arguments, corrupt JSON, and malformed package entries."""
  mock_adb = mock.Mock()
  mock_adb.pull.return_value = True
  logger = mock.Mock()
  apks_dir = str(tmp_path / "apks")

  # 1. Empty apks_dir
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, str(tmp_path / "packages.txt"), "", logger
      )
      == {}
  )

  # 2. Empty packages_file_path
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, "", apks_dir, logger
      )
      == {}
  )

  # 3. Non-existent packages_file_path
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, str(tmp_path / "missing.txt"), apks_dir, logger
      )
      == {}
  )

  # 4. Invalid / unparseable JSON syntax
  corrupt_json_file = tmp_path / "corrupt_packages.txt"
  corrupt_json_file.write_text("{invalid json syntax")
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, str(corrupt_json_file), apks_dir, logger
      )
      == {}
  )
  logger.error.assert_any_call(
      "Failed to parse JSON from %s.", str(corrupt_json_file)
  )

  # 5. Non-dict top-level JSON value
  non_dict_json_file = tmp_path / "non_dict.txt"
  non_dict_json_file.write_text("[]")
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, str(non_dict_json_file), apks_dir, logger
      )
      == {}
  )
  logger.error.assert_any_call(
      "Expected a JSON object in %s.", str(non_dict_json_file)
  )

  # 6. JSON with non-list expected key ("packages": None)
  bad_json_file = tmp_path / "bad_packages.txt"
  bad_json_file.write_text(json.dumps({"version": "2.2.0", "packages": None}))
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, str(bad_json_file), apks_dir, logger
      )
      == {}
  )
  mock_adb.pull.assert_not_called()

  # 7. Package entries missing "name" or "installLocation" are logged and skipped while valid entries extract
  partial_entries_file = tmp_path / "partial_entries.txt"
  partial_entries_file.write_text(
      json.dumps({
          "version": "2.2.0",
          "packages": [
              {"name": "com.missing.location"},
              {"installLocation": "/data/app/missing_name.apk"},
              "not_a_dict_entry",
              {
                  "name": "com.valid.pkg",
                  "installLocation": "/data/app/valid/base.apk",
              },
          ],
      })
  )
  assert (
      automate_observation.extract_apks_from_device(
          mock_adb, str(partial_entries_file), apks_dir, logger
      )
      == {}
  )
  logger.error.assert_any_call(
      "Malformed package entry in %s: %s",
      str(partial_entries_file),
      {"name": "com.missing.location"},
  )
  logger.error.assert_any_call(
      "Malformed package entry in %s: %s",
      str(partial_entries_file),
      {"installLocation": "/data/app/missing_name.apk"},
  )
  logger.error.assert_any_call(
      "Malformed package entry in %s: %s",
      str(partial_entries_file),
      "not_a_dict_entry",
  )
  mock_adb.pull.assert_called_once_with(
      "/data/app/valid/base.apk", str(Path(apks_dir) / "com.valid.pkg")
  )


def test_classify_dir_sequential_numbering_and_failed_extraction_file(
    tmp_path: Path,
):
  """Verifies 000/001 sequential numbering, apks/ creation, and failed_extraction.txt output."""
  fingerprint = "google/lynx/lynx:17/CP2A.260705.006/123456:user/release-keys"
  build_json_content = json.dumps({
      "version": "2.2.0",
      "buildInfo": [{"fingerprint": fingerprint}],
  })
  packages_json_content = json.dumps({
      "version": "2.2.0",
      "packages": [{
          "name": "com.example.unpullable",
          "installLocation": "/system/priv-app/Unpullable/Unpullable.apk",
      }],
  })
  staging_dir = tmp_path / "staging"
  staging_dir.mkdir()

  mock_adb = mock.Mock()
  logger = mock.Mock()

  def fake_pull_success(src: str, dst: str) -> bool:
    if src.endswith("build.txt"):
      Path(dst).write_text(build_json_content)
      return True
    if src == "/sdcard/hubble/results":
      res_dir = Path(dst) / "results"
      res_dir.mkdir(parents=True, exist_ok=True)
      (res_dir / "packages.txt").write_text(packages_json_content)
      return True
    # Fail APK pull so failed_extraction.txt is written
    return False

  mock_adb.pull.side_effect = fake_pull_success
  mock_adb.shell.return_value = False

  # Run 1: extract_apks=False -> allocates 000 without apks/ directory
  dir_000 = automate_observation.classify_dir_using_build_fingerprint(
      mock_adb,
      "/sdcard/hubble/results",
      str(tmp_path),
      extract_apks=False,
      logger=logger,
      tmp_dir=str(staging_dir),
  )
  assert dir_000 == str(tmp_path / fingerprint / "000")
  assert (staging_dir / "device_build.txt").is_file()
  assert Path(dir_000).is_dir()
  assert not (Path(dir_000) / "apks").exists()

  # Run 2: extract_apks=True -> increments to 001, creates apks/, and writes failed_extraction.txt
  dir_001 = automate_observation.classify_dir_using_build_fingerprint(
      mock_adb,
      "/sdcard/hubble/results",
      str(tmp_path),
      extract_apks=True,
      logger=logger,
      tmp_dir=str(staging_dir),
  )
  assert dir_001 == str(tmp_path / fingerprint / "001")
  failed_file = Path(dir_001) / "apks" / "failed_extraction.txt"
  assert failed_file.is_file()
  assert json.loads(failed_file.read_text()) == {
      "com.example.unpullable": "/system/priv-app/Unpullable/Unpullable.apk"
  }

  # Run 3: adb pull of results dir fails -> returns None
  def fake_pull_source_fail(src: str, dst: str) -> bool:
    if src.endswith("build.txt"):
      Path(dst).write_text(build_json_content)
      return True
    return False

  mock_adb.pull.side_effect = fake_pull_source_fail
  dir_002 = automate_observation.classify_dir_using_build_fingerprint(
      mock_adb,
      "/sdcard/hubble/results",
      str(tmp_path),
      extract_apks=False,
      logger=logger,
      tmp_dir=str(staging_dir),
  )
  assert dir_002 is None


@pytest.mark.filterwarnings("error::DeprecationWarning")
def test_classify_dir_adb_backup_fallback(tmp_path: Path):
  """Verifies adb backup decompression, tar extraction, path-traversal rejection, and source_dir move."""
  fingerprint = "google/lynx/lynx:17/CP2A.260705.006/999:user/release-keys"
  build_bytes = json.dumps({
      "version": "2.2.0",
      "buildInfo": [{"fingerprint": fingerprint}],
  }).encode("utf-8")
  packages_bytes = json.dumps({
      "version": "2.2.0",
      "packages": [{
          "name": "com.example.backup_app",
          "installLocation": "/data/app/backup_app/base.apk",
      }],
  }).encode("utf-8")

  # Construct an in-memory tar archive matching Android backup layout:
  # apps/com.uraniborg.hubble/ef/results/{build.txt, packages.txt}
  tar_buffer = io.BytesIO()
  with tarfile.open(fileobj=tar_buffer, mode="w") as tar:
    for rel_name, payload in [
        ("apps/com.uraniborg.hubble/ef/results/build.txt", build_bytes),
        ("apps/com.uraniborg.hubble/ef/results/packages.txt", packages_bytes),
    ]:
      info = tarfile.TarInfo(name=rel_name)
      info.size = len(payload)
      tar.addfile(info, io.BytesIO(payload))

  # Prepend a 24-byte Android backup header: classify_dir_using_build_fingerprint
  # slices compressed_backup_filecontent[24:] before calling zlib.decompress.
  header_24_bytes = b"ANDROID BACKUP\n5\n1\nnone\n"
  assert len(header_24_bytes) == 24
  ab_payload = header_24_bytes + zlib.compress(tar_buffer.getvalue())

  staging_dir = tmp_path / "backup_staging"
  staging_dir.mkdir()
  results_root = tmp_path / "results"

  mock_adb = mock.Mock()
  logger = mock.Mock()

  # Simulate build.txt pull failing so adb_pull_failed=True triggers adb backup
  def fake_pull(src: str, dst: str) -> bool:
    if src.endswith("build.txt"):
      return False
    # Succeed when pulling the APK listed in packages.txt
    if src == "/data/app/backup_app/base.apk":
      return True
    return False

  def fake_backup(ab_path: str, pkg_name: str) -> bool:
    assert pkg_name == automate_observation.HUBBLE_PACKAGE_NAME
    Path(ab_path).write_bytes(ab_payload)
    return True

  mock_adb.pull.side_effect = fake_pull
  mock_adb.backup.side_effect = fake_backup

  out_dir = automate_observation.classify_dir_using_build_fingerprint(
      mock_adb,
      "/sdcard/hubble/results",
      str(results_root),
      extract_apks=True,
      logger=logger,
      tmp_dir=str(staging_dir),
  )

  assert out_dir == str(results_root / fingerprint / "000")
  assert (staging_dir / "hubble_results.ab").is_file()
  assert (staging_dir / "hubble_results.tar").is_file()
  assert (Path(out_dir) / "results" / "build.txt").is_file()
  assert (Path(out_dir) / "results" / "packages.txt").is_file()
  assert (Path(out_dir) / "apks" / "com.example.backup_app").is_dir()

  # Verify tarfile filter="data" blocks "../escape.txt" path traversal
  if hasattr(tarfile, "data_filter"):
    evil_tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=evil_tar_buffer, mode="w") as tar:
      escape_info = tarfile.TarInfo(name="../escape.txt")
      escape_info.size = 6
      tar.addfile(escape_info, io.BytesIO(b"pwned\n"))
    evil_ab_payload = header_24_bytes + zlib.compress(
        evil_tar_buffer.getvalue()
    )
    mock_adb.backup.side_effect = lambda ab_path, _pkg: (
        Path(ab_path).write_bytes(evil_ab_payload) or True
    )
    with pytest.raises(tarfile.FilterError):
      automate_observation.classify_dir_using_build_fingerprint(
          mock_adb,
          "/sdcard/hubble/results",
          str(results_root),
          extract_apks=False,
          logger=logger,
          tmp_dir=str(staging_dir),
      )
    assert not (tmp_path / "escape.txt").exists()

  # Also verify returning None when adb backup itself fails
  mock_adb.backup.side_effect = None
  mock_adb.backup.return_value = False
  assert (
      automate_observation.classify_dir_using_build_fingerprint(
          mock_adb,
          "/sdcard/hubble/results",
          str(results_root),
          extract_apks=False,
          logger=logger,
          tmp_dir=str(staging_dir),
      )
      is None
  )


@mock.patch("automate_observation.classify_dir_using_build_fingerprint")
def test_extract_results_and_apks_destination_normalization_and_validation(
    mock_classify: mock.MagicMock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies destination path normalization (/results suffix, trailing slashes, cwd default, and file collision)."""
  mock_adb = mock.Mock()
  logger = mock.Mock()
  mock_classify.return_value = "/final/target/000"
  staging_dir = str(tmp_path / "staging")

  # 1. Destination without "results" basename -> appends "/results" and forwards tmp_dir
  custom_out = tmp_path / "custom_out"
  res = automate_observation.extract_results_and_apks(
      mock_adb,
      "/sdcard/hubble/results",
      str(custom_out),
      logger,
      extract_apks=True,
      pull_preinstalled_only=True,
      tmp_dir=staging_dir,
  )
  expected_dir_1 = str(custom_out / "results")
  assert res == "/final/target/000"
  assert Path(expected_dir_1).is_dir()
  mock_classify.assert_called_once_with(
      mock_adb,
      "/sdcard/hubble/results",
      expected_dir_1,
      True,
      logger,
      pull_preinstalled_only=True,
      tmp_dir=staging_dir,
      events=None,
  )

  # 2. Destination already ending with "results" + trailing slashes -> does not duplicate "/results"
  mock_classify.reset_mock()
  already_results = str(tmp_path / "already" / "results") + "///"
  automate_observation.extract_results_and_apks(
      mock_adb,
      "/sdcard/hubble/results",
      already_results,
      logger,
  )
  expected_dir_2 = str(tmp_path / "already" / "results")
  assert Path(expected_dir_2).is_dir()
  mock_classify.assert_called_once_with(
      mock_adb,
      "/sdcard/hubble/results",
      expected_dir_2,
      False,
      logger,
      pull_preinstalled_only=False,
      tmp_dir="/tmp",
      events=None,
  )

  # 3. Empty destination "" -> defaults to <cwd>/results
  mock_classify.reset_mock()
  cwd_dir = tmp_path / "cwd_workspace"
  cwd_dir.mkdir()
  monkeypatch.chdir(cwd_dir)
  automate_observation.extract_results_and_apks(
      mock_adb,
      "/sdcard/hubble/results",
      "",
      logger,
  )
  expected_dir_3 = str(cwd_dir / "results")
  assert Path(expected_dir_3).is_dir()
  mock_classify.assert_called_once_with(
      mock_adb,
      "/sdcard/hubble/results",
      expected_dir_3,
      False,
      logger,
      pull_preinstalled_only=False,
      tmp_dir="/tmp",
      events=None,
  )

  # 4. Target results_dir exists as a regular file -> logs error and returns None
  mock_classify.reset_mock()
  file_collision_parent = tmp_path / "collision"
  file_collision_parent.mkdir()
  (file_collision_parent / "results").write_text("not a directory")
  invalid_res = automate_observation.extract_results_and_apks(
      mock_adb,
      "/sdcard/hubble/results",
      str(file_collision_parent),
      logger,
  )
  assert invalid_res is None
  logger.error.assert_called_with("Supplied (--output) path is invalid.")
  mock_classify.assert_not_called()


def test_extract_selinux_policies_item_by_item_and_partial_failures(
    tmp_path: Path,
):
  """Verifies selinux/system and selinux/vendor creation and resilient item-by-item pulling."""
  mock_adb = mock.Mock()
  logger = mock.Mock()

  # Simulate /system/etc/selinux ls succeeding, /vendor/etc/selinux ls returning False (partial stat)
  mock_adb.shell.side_effect = [True, False]
  mock_adb.get_result.side_effect = [
      ["plat_sepolicy.cil", "plat_file_contexts"],
      ["vendor_sepolicy.cil"],
  ]

  # Simulate first system policy pull failing, remaining pulls succeeding
  def fake_pull(src: str, dst: str) -> bool:
    if src == "/system/etc/selinux/plat_sepolicy.cil":
      return False
    return True

  mock_adb.pull.side_effect = fake_pull

  automate_observation.extract_selinux_policies(mock_adb, str(tmp_path), logger)

  sys_target = os.path.join(str(tmp_path), "selinux/system/")
  vendor_target = os.path.join(str(tmp_path), "selinux/vendor/")
  assert (tmp_path / "selinux" / "system").is_dir()
  assert (tmp_path / "selinux" / "vendor").is_dir()

  mock_adb.shell.assert_any_call(["ls", "/system/etc/selinux"])
  mock_adb.shell.assert_any_call(["ls", "/vendor/etc/selinux"])

  assert mock_adb.pull.call_count == 3
  mock_adb.pull.assert_any_call(
      "/system/etc/selinux/plat_sepolicy.cil", sys_target
  )
  mock_adb.pull.assert_any_call(
      "/system/etc/selinux/plat_file_contexts", sys_target
  )
  mock_adb.pull.assert_any_call(
      "/vendor/etc/selinux/vendor_sepolicy.cil", vendor_target
  )

  logger.warning.assert_any_call(
      "Failed to fully stat contents in %s", "/vendor/etc/selinux"
  )
  logger.warning.assert_any_call(
      "Failed to pull %s. Continuing...",
      "/system/etc/selinux/plat_sepolicy.cil",
  )


def test_is_xiaomi_phone_handles_malformed_getprop_and_detects_xiaomi():
  """Verifies is_xiaomi_phone ignores malformed getprop lines without ': ' and preserves values containing ': '."""
  logger = mock.Mock()
  mock_adb = mock.Mock()

  # 1. adb shell getprop failure returns False
  mock_adb.shell.return_value = False
  assert automate_observation.is_xiaomi_phone(mock_adb, logger) is False

  # 2. Malformed lines containing 'oem' or 'brand' without ': ' do not raise IndexError
  mock_adb.shell.return_value = True
  mock_adb.get_result.return_value = [
      "[ro.product.oem_multiline_without_colon]",
      "warning: brand property truncated without colon",
      "",
      "[ro.product.brand]: [google]",
      "[ro.product.oem]: [pixel]",
  ]
  assert automate_observation.is_xiaomi_phone(mock_adb, logger) is False

  # 3. Detects Xiaomi in brand after skipping malformed lines, even when value contains ': '
  mock_adb.get_result.return_value = [
      "oem line without colon delimiter",
      "[ro.product.brand]: [sub-brand: Xiaomi]",
  ]
  assert automate_observation.is_xiaomi_phone(mock_adb, logger) is True

  # 4. Detects Xiaomi in oem property when value contains ': '
  mock_adb.get_result.return_value = [
      "brand line without colon delimiter",
      "[ro.oem.key1]: [vendor: xiaomi_global]",
  ]
  assert automate_observation.is_xiaomi_phone(mock_adb, logger) is True


def test_is_hubble_installed_detection_and_runtime_error():
  """Verifies is_hubble_installed package detection and RuntimeError on ADB shell failure."""
  logger = mock.Mock()
  mock_adb = mock.Mock()

  # 1. Raises RuntimeError when pm list packages fails
  mock_adb.shell.return_value = False
  with pytest.raises(RuntimeError, match="Querying for Hubble installation failed."):
    automate_observation.is_hubble_installed(mock_adb, logger)

  # 2. Returns True when com.uraniborg.hubble is present
  mock_adb.shell.return_value = True
  mock_adb.get_result.return_value = [
      "package:com.android.settings",
      "package:com.uraniborg.hubble",
  ]
  assert automate_observation.is_hubble_installed(mock_adb, logger) is True

  # 3. Returns False when com.uraniborg.hubble is absent
  mock_adb.get_result.return_value = [
      "package:com.android.settings",
  ]
  assert automate_observation.is_hubble_installed(mock_adb, logger) is False


@mock.patch("automate_observation.os.path.isfile", return_value=True)
@mock.patch("inclusion_proof_check.prefetch_log_entries", return_value=True)
@mock.patch("inclusion_proof_check.perform_inclusion_proof_check")
@mock.patch("automate_observation.set_up_logging")
@mock.patch("automate_observation.extract_selinux_policies")
@mock.patch("automate_observation.extract_results_and_apks")
@mock.patch("automate_observation.wait_for_results", return_value="/sdcard/hubble/results")
@mock.patch("automate_observation.launch_hubble", return_value=True)
@mock.patch("automate_observation.clear_logcat")
@mock.patch("automate_observation.install_hubble", return_value=True)
@mock.patch("automate_observation.AdbWrapper")
@mock.patch("automate_observation.adb_installed", return_value=True)
@mock.patch("automate_observation.verify_hubble", return_value=True)
@mock.patch("automate_observation.supported_platform", return_value=True)
def test_main_multi_device_exception_isolation_and_exit_code(
    mock_supported: mock.MagicMock,
    mock_verify_hubble: mock.MagicMock,
    mock_adb_installed: mock.MagicMock,
    mock_adb_wrapper_cls: mock.MagicMock,
    mock_install: mock.MagicMock,
    mock_clear_logcat: mock.MagicMock,
    mock_launch: mock.MagicMock,
    mock_wait_results: mock.MagicMock,
    mock_extract_results: mock.MagicMock,
    mock_extract_selinux: mock.MagicMock,
    mock_set_up_logging: mock.MagicMock,
    mock_perform_check: mock.MagicMock,
    mock_prefetch: mock.MagicMock,
    mock_isfile: mock.MagicMock,
    monkeypatch: pytest.MonkeyPatch,
):
  """Verifies pre- and post-collection exceptions isolate per device, log tracebacks, and report distinct summaries."""
  monkeypatch.setattr(
      sys,
      "argv",
      [
          "automate_observation.py",
          "-H",
          "/path/to/hubble.apk",
          "-o",
          "/tmp/out",
          "--perform_inclusion_proof_check",
          "--verifier_path=/path/to/verifier",
      ],
  )
  mock_logger = mock.Mock()
  mock_set_up_logging.return_value = mock_logger

  mock_adb_wrapper_cls.start_server.return_value = True
  mock_adb_wrapper_cls.devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
      _make_mock_device("DEV_POST_ERR"),
      _make_mock_device("DEV3"),
  ]

  def make_adb_wrapper(serial: str, _logger):
    wrapper = mock.Mock()
    wrapper.serial_number = serial
    wrapper.error_message = ""
    if serial == "DEV1":
      # DEV1: pm list packages fails -> is_hubble_installed raises RuntimeError
      wrapper.shell.return_value = False
    else:
      # DEV2, DEV_POST_ERR, DEV3: pm list packages succeeds (not installed),
      # getprop includes malformed lines without ': '
      wrapper.shell.return_value = True
      wrapper.get_result.side_effect = [
          ["package:com.android.settings"],
          [
              "malformed oem line without colon",
              "malformed brand line without colon",
              "[ro.product.brand]: [google]",
          ],
      ]
    return wrapper

  mock_adb_wrapper_cls.side_effect = make_adb_wrapper

  json_err = json.JSONDecodeError("Expecting value", "", 0)
  post_collection_err = OSError("unexpected disk error during check")

  # DEV2 raises a pre-collection parsing exception; DEV_POST_ERR and DEV3 succeed collection
  mock_extract_results.side_effect = [
      json_err,
      "/tmp/out/DEV_POST_ERR",
      "/tmp/out/DEV3",
  ]
  # DEV_POST_ERR raises an OSError after results["DEV_POST_ERR"] is recorded; DEV3 succeeds
  mock_perform_check.side_effect = [post_collection_err, True]

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()
  assert exc_info.value.code == 1

  # DEV1 failed in is_hubble_installed; DEV2, DEV_POST_ERR, DEV3 reached extract_results_and_apks
  assert mock_extract_results.call_count == 3
  assert mock_extract_selinux.call_count == 2

  # Verify logger.exception was called with the exact format string and serial numbers
  assert mock_logger.exception.call_count == 3
  exc_calls = [call.args for call in mock_logger.exception.call_args_list]
  assert (
      exc_calls[0][0] == "Unexpected error while processing device %s: %s"
      and exc_calls[0][1] == "DEV1"
      and isinstance(exc_calls[0][2], RuntimeError)
  )
  assert exc_calls[1] == (
      "Unexpected error while processing device %s: %s",
      "DEV2",
      json_err,
  )
  assert exc_calls[2] == (
      "Unexpected error while processing device %s: %s",
      "DEV_POST_ERR",
      post_collection_err,
  )

  # Verify pre-collection exception devices (DEV1, DEV2) appear in the summary with FAILED lines
  for failed_serial in ["DEV1", "DEV2"]:
    mock_logger.error.assert_any_call(
        "FAILED: Hubble data collection failed on connected device %s "
        "(exiting 1).",
        failed_serial,
    )

  # Verify DEV_POST_ERR logs the post-collection error summary, NOT verification_failed_devices or FAILED
  mock_logger.warning.assert_any_call(
      "PARTIAL SUCCESS: Hubble data collection succeeded on connected "
      "device %s, but an unexpected error occurred during post-collection "
      "processing (exiting 1).",
      "DEV_POST_ERR",
  )
  for call in mock_logger.warning.call_args_list:
    assert call.args != (
        "PARTIAL SUCCESS: Hubble data collection succeeded on connected "
        "device %s, but inclusion proof verification failed (exiting 1).",
        "DEV_POST_ERR",
    )
  for call in mock_logger.error.call_args_list:
    assert call.args != (
        "FAILED: Hubble data collection failed on connected device %s "
        "(exiting 1).",
        "DEV_POST_ERR",
    )
  mock_logger.info.assert_any_call(
      "Hubble output files can be found at: %s", "/tmp/out/DEV_POST_ERR"
  )

  # Verify DEV3 still completed and logged SUCCESS summary
  mock_logger.info.assert_any_call(
      "SUCCESS! Hubble was successfully deployed and executed on "
      "connected device %s.",
      "DEV3",
  )
  mock_logger.info.assert_any_call(
      "Hubble output files can be found at: %s", "/tmp/out/DEV3"
  )


# --- --serial -----------------------------------------------------------------


_MULTI_DEVICE_WARNING = "More than 1 device connected!"


@pytest.fixture
def serial_main_mocks():
  """Patches main()'s collaborators so every device collects successfully.

  extract_results_and_apks returns /tmp/out/<serial> for whichever device is
  being processed, so tests can assert exactly which devices ran.
  """
  patch_targets = [
      "supported_platform", "verify_hubble", "adb_installed", "AdbWrapper",
      "is_hubble_installed", "is_xiaomi_phone", "install_hubble",
      "clear_logcat", "launch_hubble", "wait_for_results",
      "extract_results_and_apks", "extract_selinux_policies",
      "set_up_logging",
  ]
  with contextlib.ExitStack() as stack:
    mocks = {
        name: stack.enter_context(mock.patch(f"automate_observation.{name}"))
        for name in patch_targets
    }
    mocks["supported_platform"].return_value = True
    mocks["verify_hubble"].return_value = True
    mocks["adb_installed"].return_value = True
    mocks["AdbWrapper"].start_server.return_value = True
    mocks["is_hubble_installed"].return_value = False
    mocks["is_xiaomi_phone"].return_value = False
    mocks["install_hubble"].return_value = True
    mocks["launch_hubble"].return_value = True
    mocks["wait_for_results"].return_value = "/sdcard/hubble/results"

    processed = []

    def _adb_wrapper_ctor(serial, logger):
      processed.append(serial)
      return mock.Mock()

    mocks["AdbWrapper"].side_effect = _adb_wrapper_ctor
    mocks["extract_results_and_apks"].side_effect = (
        lambda *a, **kw: f"/tmp/out/{processed[-1]}")
    mocks["logger"] = mock.Mock()
    mocks["set_up_logging"].return_value = mocks["logger"]
    mocks["processed"] = processed
    yield mocks


def _set_argv(monkeypatch: pytest.MonkeyPatch, *extra: str):
  monkeypatch.setattr(
      sys, "argv",
      ["automate_observation.py", "-H", "/path/to/hubble.apk",
       "-o", "/tmp/out", *extra])


def test_parse_arguments_serial_default_and_repeatable(
    monkeypatch: pytest.MonkeyPatch,
):
  """--serial defaults to None and accumulates in order across -s/--serial."""
  monkeypatch.setattr(sys, "argv", ["automate_observation.py"])
  assert automate_observation.parse_arguments().serial is None

  monkeypatch.setattr(
      sys, "argv",
      ["automate_observation.py", "-s", "B", "--serial", "A", "--serial=C"])
  assert automate_observation.parse_arguments().serial == ["B", "A", "C"]


def test_select_target_devices_without_serial_returns_all():
  logger = mock.Mock()
  devices = [_make_mock_device("A"), _make_mock_device("B")]
  targets, missing = automate_observation.select_target_devices(
      devices, None, logger)
  assert targets == devices
  assert targets is not devices  # a copy, so callers cannot mutate the input
  assert missing == []
  logger.error.assert_not_called()


def test_select_target_devices_filters_orders_dedupes_and_reports_missing():
  logger = mock.Mock()
  a, b, c = (_make_mock_device(s) for s in ("A", "B", "C"))
  targets, missing = automate_observation.select_target_devices(
      [a, b, c], ["C", "GONE1", "A", "C", "GONE2", "GONE1"], logger)
  assert targets == [c, a]
  assert missing == ["GONE1", "GONE2"]
  assert logger.error.call_count == 2
  logger.error.assert_any_call(
      "Requested device with serial number %s is not connected.", "GONE1")
  logger.error.assert_any_call(
      "Requested device with serial number %s is not connected.", "GONE2")


def test_select_target_devices_empty_request_selects_nothing():
  targets, missing = automate_observation.select_target_devices(
      [_make_mock_device("A")], [], mock.Mock())
  assert targets == []
  assert missing == []


def test_main_serial_limits_and_orders_devices(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch,
):
  """Only requested devices run, in request order, without the multi-device warning."""
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
      _make_mock_device("DEV3"),
  ]
  _set_argv(monkeypatch, "--serial", "DEV3", "-s", "DEV1")

  automate_observation.main()  # no SystemExit: every selected device succeeded

  assert m["processed"] == ["DEV3", "DEV1"]
  assert m["install_hubble"].call_count == 2
  for call in m["logger"].warning.call_args_list:
    assert call.args != (_MULTI_DEVICE_WARNING,)

  success_msg = ("SUCCESS! Hubble was successfully deployed and executed on "
                 "connected device %s.")
  success_calls = [c.args for c in m["logger"].info.call_args_list
                   if c.args and c.args[0] == success_msg]
  assert success_calls == [(success_msg, "DEV3"), (success_msg, "DEV1")]


def test_main_serial_not_connected_is_reported_failed_and_exits_1(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch,
):
  """A requested serial that is not connected fails loudly; others still run."""
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
  ]
  _set_argv(monkeypatch, "--serial", "GONE", "--serial", "DEV1")

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()
  assert exc_info.value.code == 1

  assert m["processed"] == ["DEV1"]
  m["logger"].error.assert_any_call(
      "Requested device with serial number %s is not connected.", "GONE")
  m["logger"].error.assert_any_call(
      "FAILED: Requested device %s is not connected (exiting 1).", "GONE")
  # The generic collection-failure line is reserved for connected devices.
  for call in m["logger"].error.call_args_list:
    assert call.args != (
        "FAILED: Hubble data collection failed on connected device %s "
        "(exiting 1).",
        "GONE",
    )
  m["logger"].info.assert_any_call(
      "SUCCESS! Hubble was successfully deployed and executed on "
      "connected device %s.",
      "DEV1",
  )
  # DEV2 was not requested, so it must not appear in the summary at all.
  for method in (m["logger"].info, m["logger"].warning, m["logger"].error):
    for call in method.call_args_list:
      assert "DEV2" not in call.args


def test_main_without_serial_still_runs_all_and_warns(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch,
):
  """Default behaviour is unchanged: all devices run and the warning is kept."""
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = [
      _make_mock_device("DEV1"),
      _make_mock_device("DEV2"),
  ]
  _set_argv(monkeypatch)

  automate_observation.main()

  assert m["processed"] == ["DEV1", "DEV2"]
  m["logger"].warning.assert_any_call(_MULTI_DEVICE_WARNING)


@pytest.mark.parametrize("listing", [[], None], ids=["empty", "adb_failed"])
def test_main_serial_with_no_connected_devices_fails_and_exits_1(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch, listing,
):
  """--serial must not be swallowed by the "No devices connected!" early return."""
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = listing
  _set_argv(monkeypatch, "--serial", "GONE")

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()
  assert exc_info.value.code == 1

  assert m["processed"] == []
  m["logger"].error.assert_any_call(
      "FAILED: Requested device %s is not connected (exiting 1).", "GONE")
  for call in m["logger"].error.call_args_list:
    assert call.args != ("No devices connected!",)


@pytest.mark.parametrize("listing", [[], None], ids=["empty", "adb_failed"])
def test_main_without_serial_no_devices_keeps_early_return(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch, listing,
):
  """Without --serial, the pre-existing early return (exit 0) is unchanged."""
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = listing
  _set_argv(monkeypatch)

  automate_observation.main()  # no SystemExit

  assert m["processed"] == []
  m["logger"].error.assert_any_call("No devices connected!")


_NO_PROOF = "has no effect without --perform_inclusion_proof_check."
_BOTH_PULL = ("--pull-all-apks and --pull-preinstalled-apks-only were both "
              "given; only pre-installed APKs will be pulled.")
_PROOF = ("--perform_inclusion_proof_check", "--verifier_path=/v")


def _warnings_for(monkeypatch: pytest.MonkeyPatch, *extra: str) -> list[str]:
  _set_argv(monkeypatch, *extra)
  return automate_observation.validate_argument_combinations(
      automate_observation.parse_arguments())


@pytest.mark.parametrize(
    "extra",
    [
        (),
        _PROOF,
        (*_PROOF, "--check_preinstalled_only", "--cache_dir=/c",
         "--cache_prefetch_concurrency=4", "--cache_prefetch_timeout=30"),
        # Verification still uses the cache when pre-fetching is off.
        (*_PROOF, "--no_prefetch", "--cache_dir=/c"),
        ("--pull-all-apks",),
        ("--pull-preinstalled-apks-only",),
        (*_PROOF, "--pull-all-apks"),
        # Integer flags set to their defaults count as not given.
        ("--cache_prefetch_concurrency={}".format(
            inclusion_proof_check.DEFAULT_PREFETCH_CONCURRENCY),
         "--cache_prefetch_timeout={}".format(
             inclusion_proof_check.DEFAULT_PREFETCH_TIMEOUT)),
    ],
    ids=["defaults", "proof_check", "proof_check_all_options",
         "no_prefetch_with_cache_dir", "pull_all",
         "pull_preinstalled", "proof_check_and_pull_all",
         "explicit_int_defaults"],
)
def test_validate_argument_combinations_no_warnings(
    monkeypatch: pytest.MonkeyPatch, extra,
):
  assert _warnings_for(monkeypatch, *extra) == []


@pytest.mark.parametrize(
    "extra, expected",
    [
        (("--check_preinstalled_only",),
         "--check_preinstalled_only " + _NO_PROOF),
        (("--verifier_path=/v",), "--verifier_path " + _NO_PROOF),
        (("--no_prefetch",), "--no_prefetch " + _NO_PROOF),
        (("--cache_dir=/c",), "--cache_dir " + _NO_PROOF),
        (("--cache_prefetch_concurrency=4",),
         "--cache_prefetch_concurrency " + _NO_PROOF),
        (("--cache_prefetch_timeout=30",),
         "--cache_prefetch_timeout " + _NO_PROOF),
        ((*_PROOF, "--no_prefetch", "--cache_prefetch_concurrency=4"),
         "--cache_prefetch_concurrency has no effect with --no_prefetch."),
        ((*_PROOF, "--no_prefetch", "--cache_prefetch_timeout=30"),
         "--cache_prefetch_timeout has no effect with --no_prefetch."),
        (("--pull-all-apks", "--pull-preinstalled-apks-only"), _BOTH_PULL),
    ],
    ids=["check_preinstalled_only", "verifier_path", "no_prefetch",
         "cache_dir", "cache_prefetch_concurrency", "cache_prefetch_timeout",
         "no_prefetch_concurrency", "no_prefetch_timeout", "both_pull_flags"],
)
def test_validate_argument_combinations_one_warning_each(
    monkeypatch: pytest.MonkeyPatch, extra, expected,
):
  assert _warnings_for(monkeypatch, *extra) == [expected]


def test_validate_argument_combinations_reports_all_in_stable_order(
    monkeypatch: pytest.MonkeyPatch,
):
  assert _warnings_for(
      monkeypatch, "--pull-preinstalled-apks-only", "--pull-all-apks",
      "--cache_dir=/c", "--check_preinstalled_only") == [
          "--check_preinstalled_only " + _NO_PROOF,
          "--cache_dir " + _NO_PROOF,
          _BOTH_PULL,
      ]


def test_validate_argument_combinations_no_prefetch_with_both_tuning_flags(
    monkeypatch: pytest.MonkeyPatch,
):
  assert _warnings_for(
      monkeypatch, *_PROOF, "--no_prefetch", "--cache_prefetch_concurrency=4",
      "--cache_prefetch_timeout=30") == [
          "--cache_prefetch_concurrency has no effect with --no_prefetch.",
          "--cache_prefetch_timeout has no effect with --no_prefetch.",
      ]
  # Without the proof check, each flag gets only the "without" warning.
  assert _warnings_for(
      monkeypatch, "--no_prefetch", "--cache_prefetch_timeout=30") == [
          "--no_prefetch " + _NO_PROOF,
          "--cache_prefetch_timeout " + _NO_PROOF,
      ]


def test_main_logs_argument_warnings_before_doing_any_work(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch,
):
  m = serial_main_mocks
  m["supported_platform"].return_value = False  # stop right after the checks
  _set_argv(monkeypatch, "--no_prefetch", "--pull-all-apks",
            "--pull-preinstalled-apks-only")

  automate_observation.main()

  assert m["logger"].warning.call_args_list == [
      mock.call("--no_prefetch " + _NO_PROOF), mock.call(_BOTH_PULL)]


def test_main_logs_no_argument_warnings_by_default(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch,
):
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = [_make_mock_device("DEV1")]
  _set_argv(monkeypatch)

  automate_observation.main()

  m["logger"].warning.assert_not_called()


@pytest.mark.parametrize(
    "collected, collection_error, check_incomplete, expected",
    [
        (False, False, False, "failed"),
        (False, True, True, "failed"),
        (True, True, False, "partial_error"),
        (True, True, True, "partial_error"),
        (True, False, True, "partial_check_incomplete"),
        (True, False, False, "success"),
    ],
)
def test_classify_device(collected, collection_error, check_incomplete,
                         expected):
  assert automate_observation.classify_device(
      collected, collection_error, check_incomplete) == expected


def _process(monkeypatch, device, *extra, state=None):
  _set_argv(monkeypatch, *extra)
  args = automate_observation.parse_arguments()
  return automate_observation.process_device(
      device, args, mock.Mock(), automate_observation.EventEmitter(),
      state if state is not None else automate_observation.RunState())


def test_process_device_success(serial_main_mocks, monkeypatch):
  result = _process(monkeypatch, _make_mock_device("DEV1"))
  assert result == automate_observation.DeviceResult(
      status="success", results_dir="/tmp/out/DEV1")
  assert serial_main_mocks["processed"] == ["DEV1"]


def test_process_device_unauthorized_touches_nothing(
    serial_main_mocks, monkeypatch,
):
  device = _make_mock_device("DEV1")
  device.unauthorized = True
  result = _process(monkeypatch, device)
  assert result.status == "failed"
  assert result.results_dir is None
  assert result.error["reason"] == "unauthorized"
  serial_main_mocks["AdbWrapper"].assert_not_called()


def test_process_device_error_after_collection_is_partial(
    serial_main_mocks, monkeypatch,
):
  with mock.patch("automate_observation.os.path.isfile", return_value=True), \
       mock.patch("inclusion_proof_check.prefetch_log_entries",
                  return_value=True), \
       mock.patch("inclusion_proof_check.perform_inclusion_proof_check",
                  side_effect=RuntimeError("boom")):
    result = _process(monkeypatch, _make_mock_device("DEV1"),
                      "--perform_inclusion_proof_check", "--verifier_path=/v")
  assert result == automate_observation.DeviceResult(
      status="partial_error", results_dir="/tmp/out/DEV1",
      error={"reason": "unexpected_error", "message": "RuntimeError: boom"})


def test_process_device_run_state_prefetches_once(
    serial_main_mocks, monkeypatch,
):
  state = automate_observation.RunState()
  with mock.patch("automate_observation.os.path.isfile", return_value=True), \
       mock.patch("inclusion_proof_check.prefetch_log_entries",
                  return_value=True) as prefetch, \
       mock.patch("inclusion_proof_check.perform_inclusion_proof_check",
                  return_value=True):
    for serial in ("DEV1", "DEV2"):
      result = _process(monkeypatch, _make_mock_device(serial),
                        "--perform_inclusion_proof_check", "--verifier_path=/v",
                        state=state)
      assert result.status == "success"
  prefetch.assert_called_once()
  assert state.prefetched is True


def test_print_summary_logs_each_outcome_in_order():
  DeviceResult = automate_observation.DeviceResult
  outcomes = {
      "OK": DeviceResult("success", "/r/OK"),
      "GONE": DeviceResult("failed", error={"reason": "not_connected",
                                            "message": "x"}),
      "BAD": DeviceResult("failed"),
      "ERR": DeviceResult("partial_error", "/r/ERR"),
      "CHK": DeviceResult("partial_check_incomplete", "/r/CHK"),
  }
  logger = mock.Mock()
  manager = mock.Mock()
  manager.attach_mock(logger.info, "info")
  manager.attach_mock(logger.warning, "warning")
  manager.attach_mock(logger.error, "error")

  summary = automate_observation.print_summary(
      ["OK", "GONE", "BAD", "ERR", "CHK"], outcomes, ["GONE"], logger)

  assert summary == {
      "OK": {"status": "success", "results_dir": "/r/OK"},
      "GONE": {"status": "failed"},
      "BAD": {"status": "failed"},
      "ERR": {"status": "partial_error", "results_dir": "/r/ERR"},
      "CHK": {"status": "partial_check_incomplete", "results_dir": "/r/CHK"},
  }
  assert list(summary) == ["OK", "GONE", "BAD", "ERR", "CHK"]
  calls = [(c[0], c[1][0].split(":")[0], c[1][1:]) for c in manager.mock_calls]
  assert calls == [
      ("info", "SUCCESS! Hubble was successfully deployed and executed on "
       "connected device %s.", ("OK",)),
      ("info", "Hubble output files can be found at", ("/r/OK",)),
      ("error", "FAILED", ("GONE",)),
      ("error", "FAILED", ("BAD",)),
      ("warning", "PARTIAL SUCCESS", ("ERR",)),
      ("info", "Hubble output files can be found at", ("/r/ERR",)),
      ("warning", "PARTIAL SUCCESS", ("CHK",)),
      ("info", "Hubble output files can be found at", ("/r/CHK",)),
  ]
  assert "not connected" in manager.mock_calls[2][1][0]
  assert "unexpected error" in manager.mock_calls[4][1][0]
  assert "inclusion proof" in manager.mock_calls[6][1][0]


def test_print_summary_logs_check_failed_for_pinned_root_mismatch():
  DeviceResult = automate_observation.DeviceResult
  outcomes = {
      "PIN": DeviceResult(
          "partial_check_incomplete",
          "/r/PIN",
          error={"reason": automate_observation.REASON_PINNED_ROOT_MISMATCH,
                 "message": "pinned checkpoint root mismatch"}),
  }
  logger = mock.Mock()
  summary = automate_observation.print_summary(["PIN"], outcomes, [], logger)
  assert summary == {
      "PIN": {"status": "partial_check_incomplete", "results_dir": "/r/PIN"},
  }
  logger.warning.assert_not_called()
  logger.error.assert_called_once()
  assert logger.error.call_args.args[0].startswith("CHECK FAILED:")
  assert "pinned root" in logger.error.call_args.args[0]


def test_process_device_pinned_root_mismatch_reason(
    serial_main_mocks, monkeypatch,
):
  with mock.patch("automate_observation.os.path.isfile", return_value=True), \
       mock.patch("inclusion_proof_check.prefetch_log_entries",
                  return_value=True), \
       mock.patch(
           "inclusion_proof_check.perform_inclusion_proof_check",
           side_effect=inclusion_proof_check.PinnedRootMismatchError(
               "pinned checkpoint root mismatch for google_1p_apk (2026/01)")) as mock_check:
    result = _process(monkeypatch, _make_mock_device("DEV1"),
                      "--perform_inclusion_proof_check", "--verifier_path=/v")
  assert mock_check.call_args.kwargs["raise_on_pin_mismatch"] is True
  assert result.status == "partial_check_incomplete"
  assert result.results_dir == "/tmp/out/DEV1"
  assert result.error["reason"] == "pinned_root_mismatch"
  assert "pinned checkpoint root mismatch" in result.error["message"]


def test_main_duplicate_serial_failure_is_not_hidden_by_later_success(
    serial_main_mocks, monkeypatch: pytest.MonkeyPatch,
):
  """Some devices share a serial; one failing must still make the run fail."""
  m = serial_main_mocks
  m["AdbWrapper"].devices.return_value = [_make_mock_device("DUP"),
                                          _make_mock_device("DUP")]
  m["install_hubble"].side_effect = [False, True]
  _set_argv(monkeypatch)

  with pytest.raises(SystemExit) as exc_info:
    automate_observation.main()

  assert exc_info.value.code == 1
  assert m["processed"] == ["DUP", "DUP"]


def _make_popen_mock(
    returncode: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
) -> mock.Mock:
  """Creates a context-manager subprocess.Popen mock for SyscallWrapper."""
  proc = mock.MagicMock()
  proc.__enter__.return_value = proc
  proc.__exit__.return_value = False
  proc.returncode = returncode
  proc.communicate.return_value = (stdout, stderr)
  return proc


def test_adb_push_hubble_stops_on_first_success():
  """Stops pushing once the first target location succeeds cleanly."""
  mock_adb = mock.Mock()
  mock_adb.push.return_value = True
  mock_adb.get_result.return_value = ["1 file pushed."]

  automate_observation.adb_push_hubble(mock_adb, "hubble.apk")

  mock_adb.push.assert_called_once_with(
      os.path.abspath("hubble.apk"), "/storage/sdcard0/Download/"
  )


def test_adb_push_hubble_falls_back_when_first_push_fails():
  """Tries /sdcard/Download/ when the first adb.push() call returns False."""
  mock_adb = mock.Mock()
  mock_adb.push.side_effect = [False, True]
  mock_adb.get_result.return_value = ["1 file pushed."]

  automate_observation.adb_push_hubble(mock_adb, "hubble.apk")

  expected_apk = os.path.abspath("hubble.apk")
  assert mock_adb.push.call_args_list == [
      mock.call(expected_apk, "/storage/sdcard0/Download/"),
      mock.call(expected_apk, "/sdcard/Download/"),
  ]


@pytest.mark.parametrize(
    "first_output",
    [
        ["adb: error: failed to copy"],
        ["ERROR: permission denied"],
        ["Transfer Failed"],
    ],
)
def test_adb_push_hubble_falls_back_on_error_or_fail_substring(
    first_output: list[str],
):
  """Falls back when output contains case-insensitive error or fail."""
  mock_adb = mock.Mock()
  mock_adb.push.return_value = True
  mock_adb.get_result.side_effect = [first_output, ["1 file pushed."]]

  automate_observation.adb_push_hubble(mock_adb, "hubble.apk")

  expected_apk = os.path.abspath("hubble.apk")
  assert mock_adb.push.call_args_list == [
      mock.call(expected_apk, "/storage/sdcard0/Download/"),
      mock.call(expected_apk, "/sdcard/Download/"),
  ]


@pytest.mark.parametrize("am_result", [True, False])
def test_launch_hubble_calls_am_start(am_result: bool):
  """Forwards Hubble's package and MainActivity to AdbWrapper.am_start()."""
  mock_adb = mock.Mock()
  mock_adb.am_start.return_value = am_result

  assert automate_observation.launch_hubble(mock_adb) is am_result
  mock_adb.am_start.assert_called_once_with(
      action_name=None,
      extra_string=None,
      package_name="com.uraniborg.hubble",
      component_name="com.uraniborg.hubble.MainActivity",
  )


def test_install_and_launch_hubble_with_real_adb_wrapper_success(
    tmp_path: Path,
):
  """Exercises install_hubble() and launch_hubble() with a real AdbWrapper."""
  apk_file = tmp_path / "hubble.apk"
  apk_file.write_text("dummy apk")
  logger = mock.Mock()
  adb = syscall_wrapper.AdbWrapper("SER123", logger)
  args = argparse.Namespace(hubble=str(apk_file))

  def make_ok_proc(*_args, **_kwargs):
    return _make_popen_mock(returncode=0, stdout=b"Success\n")

  with mock.patch(
      "syscall_wrapper.subprocess.Popen", side_effect=make_ok_proc
  ) as popen:
    assert automate_observation.install_hubble(adb, args, logger) is True
    assert automate_observation.launch_hubble(adb) is True

  assert popen.call_args_list[0].args[0] == [
      "adb", "-s", "SER123", "install", str(apk_file)
  ]
  assert popen.call_args_list[1].args[0] == [
      "adb",
      "-s",
      "SER123",
      "shell",
      "am",
      "start",
      "-n",
      "com.uraniborg.hubble/com.uraniborg.hubble.MainActivity",
  ]


@pytest.mark.parametrize(
    "stderr,expected_message",
    [
        (b"adb: error: device offline\n", "adb: error: device offline"),
        (b"", "adb install failed"),
    ],
)
def test_install_hubble_real_adb_wrapper_error_message(
    tmp_path: Path, stderr: bytes, expected_message: str
):
  """Preserves adb stderr on install failure and falls back when empty."""
  apk_file = tmp_path / "hubble.apk"
  apk_file.write_text("dummy apk")
  logger = mock.Mock()
  adb = syscall_wrapper.AdbWrapper("SER123", logger)
  args = argparse.Namespace(hubble=str(apk_file))

  with mock.patch(
      "syscall_wrapper.subprocess.Popen",
      return_value=_make_popen_mock(returncode=1, stderr=stderr),
  ):
    assert automate_observation.install_hubble(adb, args, logger) is False

  assert adb.error_message == expected_message


@pytest.mark.parametrize(
    "returncode,stderr,expected_detail",
    [
        # `am start` exits 0 when the activity is missing and prints to stderr.
        (
            0,
            b"Error type 3\nError: Activity class does not exist.\n",
            "Error type 3\nError: Activity class does not exist.",
        ),
        (1, b"adb: error: device offline\n", "adb: error: device offline"),
        (1, b"", "adb am start failed"),
    ],
)
def test_process_device_launch_failure_with_real_adb_wrapper(
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    stderr: bytes,
    expected_detail: str,
):
  """Reports launch_failed (not AttributeError) using a real AdbWrapper."""
  _set_argv(monkeypatch)
  args = automate_observation.parse_arguments()
  device = _make_mock_device("SER123")

  with mock.patch(
      "automate_observation.is_hubble_installed", return_value=False
  ), mock.patch(
      "automate_observation.is_xiaomi_phone", return_value=False
  ), mock.patch(
      "automate_observation.install_hubble", return_value=True
  ), mock.patch("automate_observation.clear_logcat"), mock.patch(
      "syscall_wrapper.subprocess.Popen",
      return_value=_make_popen_mock(returncode=returncode, stderr=stderr),
  ):
    result = automate_observation.process_device(
        device,
        args,
        mock.Mock(),
        automate_observation.EventEmitter(),
        automate_observation.RunState(),
    )

  assert result.status == automate_observation.STATUS_FAILED
  assert result.error == {
      "reason": automate_observation.REASON_LAUNCH_FAILED,
      "message": f"Failed to launch Hubble: {expected_detail}",
  }


def test_terminate_logcat_and_wait_for_results():
  """Matches Hubble's completion log line and forwards patterns to logcat_find."""
  logger = mock.Mock()
  assert automate_observation.terminate_logcat("unrelated line", logger) is None
  assert (
      automate_observation.terminate_logcat(
          "HUBBLE: Results are available at: /sdcard/hubble/out", logger
      )
      == "/sdcard/hubble/out"
  )

  mock_adb = mock.Mock()
  mock_adb.logcat_find.return_value = "/sdcard/hubble/out"
  assert automate_observation.wait_for_results(mock_adb, logger) == (
      "/sdcard/hubble/out"
  )
  mock_adb.logcat_find.assert_called_once_with(
      ["HUBBLE:W", "*:S"], automate_observation.terminate_logcat
  )


def test_verify_hubble_resolves_symlink_and_checks_extension(tmp_path: Path):
  """Resolves symlinks and accepts only paths ending with .apk."""
  logger = mock.Mock()
  apk_file = tmp_path / "app-debug.apk"
  apk_file.write_text("apk")
  link_path = tmp_path / "latest"
  link_path.symlink_to(apk_file)

  args = argparse.Namespace(hubble=str(link_path))
  assert automate_observation.verify_hubble(args, logger) is True
  assert args.hubble == os.path.realpath(str(apk_file))

  bad_file = tmp_path / "not_an_apk.zip"
  bad_file.write_text("zip")
  bad_args = argparse.Namespace(hubble=str(bad_file))
  assert automate_observation.verify_hubble(bad_args, logger) is False


@pytest.mark.parametrize(
    "platform_name,major,minor,expected",
    [
        ("linux", 3, 9, True),
        ("darwin", 3, 12, True),
        ("win32", 3, 12, False),
        ("linux", 3, 8, False),
    ],
)
def test_supported_platform(
    monkeypatch: pytest.MonkeyPatch,
    platform_name: str,
    major: int,
    minor: int,
    expected: bool,
):
  """Allows Linux and macOS on Python 3.9+ and rejects older or other OSes."""
  monkeypatch.setattr(sys, "platform", platform_name)
  monkeypatch.setattr(
      sys, "version_info", types.SimpleNamespace(major=major, minor=minor)
  )
  assert automate_observation.supported_platform(mock.Mock()) is expected


@pytest.mark.parametrize("return_code,expected", [(0, True), (1, False)])
def test_adb_installed(return_code: int, expected: bool):
  """Checks `which adb` return code via SyscallWrapper."""
  sw = mock.Mock()
  sw.return_code = return_code
  sw.result_final = ["/usr/bin/adb"] if return_code == 0 else []

  with mock.patch("automate_observation.SyscallWrapper", return_value=sw):
    assert automate_observation.adb_installed(mock.Mock()) is expected


@pytest.mark.parametrize("env_var", ["ANDROID_HOME", "ANDROID_SDK_ROOT"])
def test_ensure_android_sdk_from_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, env_var: str
):
  """Returns True when ANDROID_HOME or ANDROID_SDK_ROOT is set."""
  monkeypatch.delenv("ANDROID_HOME", raising=False)
  monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
  monkeypatch.setenv(env_var, "/custom/android-sdk")
  project_dir = tmp_path / "Hubble"
  project_dir.mkdir()

  assert (
      automate_observation.ensure_android_sdk(str(project_dir), mock.Mock())
      is True
  )
  assert not (project_dir / "local.properties").exists()


def test_ensure_android_sdk_from_local_properties(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
  """Accepts an existing sdk.dir (including '=') and rejects a stale one."""
  monkeypatch.delenv("ANDROID_HOME", raising=False)
  monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
  fake_home = tmp_path / "home"
  fake_home.mkdir()
  monkeypatch.setenv("HOME", str(fake_home))

  sdk_dir = tmp_path / "sdk=v1"
  sdk_dir.mkdir()
  project_dir = tmp_path / "Hubble"
  project_dir.mkdir()
  local_props = project_dir / "local.properties"
  original_content = f"sdk.dir={sdk_dir}\n"
  local_props.write_text(original_content)

  assert (
      automate_observation.ensure_android_sdk(str(project_dir), mock.Mock())
      is True
  )
  assert local_props.read_text() == original_content

  local_props.write_text(f"sdk.dir={tmp_path / 'missing-sdk'}\n")
  assert (
      automate_observation.ensure_android_sdk(str(project_dir), mock.Mock())
      is False
  )


@pytest.mark.parametrize(
    "platform_name,rel_sdk_dir",
    [
        ("darwin", "Library/Android/sdk"),
        ("linux", "Android/Sdk"),
    ],
)
def test_ensure_android_sdk_autodetects_and_rewrites_local_properties(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    platform_name: str,
    rel_sdk_dir: str,
):
  """Auto-detects the platform SDK and preserves unrelated local.properties."""
  monkeypatch.delenv("ANDROID_HOME", raising=False)
  monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
  monkeypatch.setattr(sys, "platform", platform_name)
  fake_home = tmp_path / "home"
  sdk_dir = fake_home / rel_sdk_dir
  sdk_dir.mkdir(parents=True)
  monkeypatch.setenv("HOME", str(fake_home))

  project_dir = tmp_path / "Hubble"
  project_dir.mkdir()
  local_props = project_dir / "local.properties"

  assert (
      automate_observation.ensure_android_sdk(str(project_dir), mock.Mock())
      is True
  )
  assert local_props.read_text() == f"sdk.dir={sdk_dir}\n"

  local_props.write_text(
      "# Keep comment\n"
      f"sdk.dir={tmp_path / 'stale'}\n"
      "other.prop=value\n"
  )
  assert (
      automate_observation.ensure_android_sdk(str(project_dir), mock.Mock())
      is True
  )
  assert local_props.read_text() == (
      "# Keep comment\n"
      "other.prop=value\n"
      f"sdk.dir={sdk_dir}\n"
  )


@pytest.mark.parametrize("platform_name", ["darwin", "linux", "win32"])
def test_ensure_android_sdk_not_found(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform_name: str
):
  """Returns False when no env var, local.properties, or default SDK exists."""
  monkeypatch.delenv("ANDROID_HOME", raising=False)
  monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
  monkeypatch.setattr(sys, "platform", platform_name)
  fake_home = tmp_path / "home"
  fake_home.mkdir()
  monkeypatch.setenv("HOME", str(fake_home))
  project_dir = tmp_path / "Hubble"
  project_dir.mkdir()

  assert (
      automate_observation.ensure_android_sdk(str(project_dir), mock.Mock())
      is False
  )
  assert not (project_dir / "local.properties").exists()


def _setup_fake_uraniborg_tree(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[Path, Path]:
  """Redirects automate_observation.__file__ into an isolated tmp_path tree."""
  fake_script = tmp_path / "scripts" / "python" / "automate_observation.py"
  fake_script.parent.mkdir(parents=True)
  fake_script.write_text("")
  monkeypatch.setattr(automate_observation, "__file__", str(fake_script))
  hubble_dir = tmp_path / "AndroidStudioProject" / "Hubble"
  hubble_dir.mkdir(parents=True)
  latest_link = tmp_path / "prebuilts" / "APK" / "latest"
  return hubble_dir, latest_link


def test_rebuild_hubble_success_creates_and_replaces_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
  """Runs gradlew assembleDebug and creates or replaces prebuilts/APK/latest."""
  hubble_dir, latest_link = _setup_fake_uraniborg_tree(monkeypatch, tmp_path)
  sw = mock.Mock()
  sw.error_occured = False
  sw.result_final = ["BUILD SUCCESSFUL"]

  with mock.patch(
      "automate_observation.ensure_android_sdk", return_value=True
  ), mock.patch("automate_observation.SyscallWrapper", return_value=sw):
    apk_path, error = automate_observation.rebuild_hubble(mock.Mock())

  expected_target = (
      "../../AndroidStudioProject/Hubble/app/build/outputs/apk/debug/"
      "app-debug.apk"
  )
  assert error is None
  assert apk_path == str(latest_link)
  assert os.readlink(latest_link) == expected_target
  sw.call_returnable_command.assert_called_once_with(
      [str(hubble_dir / "gradlew"), "assembleDebug"], cwd=str(hubble_dir)
  )

  # Replacing an existing broken symlink succeeds cleanly.
  latest_link.unlink()
  latest_link.symlink_to("nonexistent-target")
  with mock.patch(
      "automate_observation.ensure_android_sdk", return_value=True
  ), mock.patch("automate_observation.SyscallWrapper", return_value=sw):
    apk_path, error = automate_observation.rebuild_hubble(mock.Mock())

  assert error is None
  assert apk_path == str(latest_link)
  assert os.readlink(latest_link) == expected_target


def test_rebuild_hubble_gradle_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
  """Returns hubble_build_failed without touching latest when Gradle fails."""
  _, latest_link = _setup_fake_uraniborg_tree(monkeypatch, tmp_path)
  sw = mock.Mock()
  sw.error_occured = True
  sw.return_code = 1
  sw.error_message = "compile failed"

  with mock.patch(
      "automate_observation.ensure_android_sdk", return_value=True
  ), mock.patch("automate_observation.SyscallWrapper", return_value=sw):
    apk_path, error = automate_observation.rebuild_hubble(mock.Mock())

  assert apk_path is None
  assert error == {
      "reason": automate_observation.REASON_HUBBLE_BUILD_FAILED,
      "message": "Failed to (re)build Hubble APK: [1] compile failed",
  }
  assert not latest_link.exists() and not latest_link.is_symlink()


def test_rebuild_hubble_symlink_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
  """Returns hubble_build_failed when removing or creating latest raises."""
  _, latest_link = _setup_fake_uraniborg_tree(monkeypatch, tmp_path)
  latest_link.parent.mkdir(parents=True)
  latest_link.symlink_to("old-target")
  sw = mock.Mock()
  sw.error_occured = False
  sw.result_final = []

  with mock.patch(
      "automate_observation.ensure_android_sdk", return_value=True
  ), mock.patch(
      "automate_observation.SyscallWrapper", return_value=sw
  ), mock.patch(
      "automate_observation.os.remove", side_effect=OSError("permission denied")
  ):
    apk_path, error = automate_observation.rebuild_hubble(mock.Mock())

  assert apk_path is None
  assert error["reason"] == automate_observation.REASON_HUBBLE_BUILD_FAILED
  assert "Failed to remove old symlink" in error["message"]

  with mock.patch(
      "automate_observation.ensure_android_sdk", return_value=True
  ), mock.patch(
      "automate_observation.SyscallWrapper", return_value=sw
  ), mock.patch(
      "automate_observation.os.symlink", side_effect=OSError("read-only fs")
  ):
    apk_path, error = automate_observation.rebuild_hubble(mock.Mock())

  assert apk_path is None
  assert error["reason"] == automate_observation.REASON_HUBBLE_BUILD_FAILED
  assert "Failed to create symlink" in error["message"]


def test_run_assigns_rebuilt_hubble_path(monkeypatch: pytest.MonkeyPatch):
  """Passes the rebuilt APK path into verify_hubble when -H is omitted."""
  monkeypatch.setattr(sys, "argv", ["automate_observation.py"])
  args = automate_observation.parse_arguments()
  assert args.hubble is None

  with mock.patch(
      "automate_observation.supported_platform", return_value=True
  ), mock.patch(
      "automate_observation.rebuild_hubble",
      return_value=("/tmp/rebuilt.apk", None),
  ), mock.patch(
      "automate_observation.verify_hubble", return_value=False
  ) as verify_mock:
    automate_observation.run(
        args, mock.Mock(), automate_observation.EventEmitter()
    )

  assert args.hubble == "/tmp/rebuilt.apk"
  verify_mock.assert_called_once()


def _build_ab_payload(entries: list[tuple[str, bytes]]) -> bytes:
  """Builds a 24-byte-prefixed zlib-compressed tar archive for adb backup."""
  tar_buffer = io.BytesIO()
  with tarfile.open(fileobj=tar_buffer, mode="w") as tar:
    for rel_name, payload in entries:
      info = tarfile.TarInfo(name=rel_name)
      info.size = len(payload)
      tar.addfile(info, io.BytesIO(payload))
  header = b"ANDROID BACKUP\n5\n1\nnone\n"
  assert len(header) == 24
  return header + zlib.compress(tar_buffer.getvalue())


def test_classify_dir_adb_backup_missing_preinstalled_and_failed_apks(
    tmp_path: Path,
):
  """Covers missing preinstalled_packages.txt and failed_extraction.txt in backup."""
  fingerprint = "google/lynx/lynx:17/CP2A/1:user/release-keys"
  build_bytes = json.dumps({
      "version": "2.2.0",
      "buildInfo": [{"fingerprint": fingerprint}],
  }).encode("utf-8")
  packages_bytes = json.dumps({
      "version": "2.2.0",
      "packages": [{
          "name": "com.example.fail",
          "installLocation": "/data/app/fail/base.apk",
      }],
  }).encode("utf-8")
  ab_payload = _build_ab_payload([
      ("apps/com.uraniborg.hubble/ef/results/build.txt", build_bytes),
      ("apps/com.uraniborg.hubble/ef/results/packages.txt", packages_bytes),
  ])

  mock_adb = mock.Mock()
  mock_adb.device_serial_number = "SER123"
  mock_adb.pull.return_value = False
  mock_adb.shell.return_value = False
  mock_adb.backup.side_effect = lambda dst, _pkg: (
      Path(dst).write_bytes(ab_payload),
      True,
  )[1]

  # Case 1: pull_preinstalled_only=True with no preinstalled_packages.txt.
  staging_1 = tmp_path / "staging_1"
  staging_1.mkdir()
  assert (
      automate_observation.classify_dir_using_build_fingerprint(
          mock_adb,
          "/sdcard/hubble/results",
          str(tmp_path / "out_1"),
          extract_apks=True,
          logger=mock.Mock(),
          pull_preinstalled_only=True,
          tmp_dir=str(staging_1),
      )
      is None
  )

  # Case 2: failed APK extraction writes failed_extraction.txt on backup path.
  staging_2 = tmp_path / "staging_2"
  staging_2.mkdir()
  out_2 = tmp_path / "out_2"
  target_dir = automate_observation.classify_dir_using_build_fingerprint(
      mock_adb,
      "/sdcard/hubble/results",
      str(out_2),
      extract_apks=True,
      logger=mock.Mock(),
      pull_preinstalled_only=False,
      tmp_dir=str(staging_2),
  )
  assert target_dir == str(out_2 / fingerprint / "000")
  failed_file = Path(target_dir) / "apks" / "failed_extraction.txt"
  assert json.loads(failed_file.read_text()) == {
      "com.example.fail": "/data/app/fail/base.apk"
  }


def test_set_up_logging_debug_level():
  """Sets DEBUG log level when -D is provided."""
  mod_logger = logging.getLogger("automate_observation")
  orig_handlers = list(mod_logger.handlers)
  orig_level = mod_logger.level
  mod_logger.handlers.clear()
  try:
    result = automate_observation.set_up_logging(argparse.Namespace(debug=1))
    assert result.level == logging.DEBUG
  finally:
    mod_logger.handlers[:] = orig_handlers
    mod_logger.setLevel(orig_level)


def test_event_emitter_close_ignores_oserror():
  """Swallows OSError when closing the event stream and clears the handle."""
  stream = mock.Mock()
  stream.close.side_effect = OSError("broken pipe")
  emitter = automate_observation.EventEmitter(stream)

  emitter.close()
  emitter.close()
  stream.close.assert_called_once_with()
  assert not emitter.enabled


def test_simple_adb_helper_wrappers():
  """Covers clear_logcat, remove_previous_installation, and Xiaomi launcher."""
  mock_adb = mock.Mock()
  automate_observation.clear_logcat(mock_adb)
  mock_adb.logcat_clear.assert_called_once_with()

  mock_adb.uninstall.return_value = True
  assert automate_observation.remove_previous_installation(mock_adb) is True
  mock_adb.uninstall.assert_called_once_with("com.uraniborg.hubble")

  mock_adb.am_start.return_value = False
  assert automate_observation.launch_xiaomi_file_explorer(mock_adb) is False
  mock_adb.am_start.assert_called_once_with(
      "com.mi.android.globalFileexplorer",
      "com.android.fileexplorer.FileExplorerTabActivity",
  )


def test_process_device_xiaomi_logs_file_explorer_failure(
    monkeypatch: pytest.MonkeyPatch,
):
  """Logs an error when launching Xiaomi's file explorer returns False."""
  _set_argv(monkeypatch)
  args = automate_observation.parse_arguments()
  logger = mock.Mock()

  with mock.patch("automate_observation.AdbWrapper"), mock.patch(
      "automate_observation.is_hubble_installed", return_value=False
  ), mock.patch(
      "automate_observation.is_xiaomi_phone", return_value=True
  ), mock.patch("automate_observation.adb_push_hubble"), mock.patch(
      "automate_observation.launch_xiaomi_file_explorer", return_value=False
  ), mock.patch(
      "automate_observation.wait_for_xiaomi_manual_install", return_value=False
  ):
    result = automate_observation.process_device(
        _make_mock_device("SER123"),
        args,
        logger,
        automate_observation.EventEmitter(),
        automate_observation.RunState(),
    )

  logger.error.assert_any_call("Failed to launch Xiaomi file explorer")
  assert result.error["reason"] == automate_observation.REASON_STDIN_CLOSED


if __name__ == "__main__":
  sys.exit(pytest.main([__file__]))
