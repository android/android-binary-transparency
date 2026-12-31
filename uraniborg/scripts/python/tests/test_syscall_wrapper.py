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

"""Unit tests for syscall_wrapper.py.

Note: AdbWrapper.devices() intentionally leaves DeviceInfo's schema unchanged
and does not yet classify offline, recovery, or no permissions states
separately from ready devices.
"""

import logging
import os
from pathlib import Path
import sys
from typing import Optional
from unittest import mock
import pytest

# Ensure uraniborg/scripts/python is on sys.path.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import syscall_wrapper
import termination


@pytest.fixture
def logger() -> logging.Logger:
  return mock.Mock(spec=logging.Logger)


def _make_cm_proc(
    returncode: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
) -> mock.Mock:
  """Creates a context-manager subprocess.Popen mock."""
  proc = mock.MagicMock()
  proc.__enter__.return_value = proc
  proc.__exit__.return_value = False
  proc.returncode = returncode
  proc.communicate.return_value = (stdout, stderr)
  return proc


def _mock_adb_with_sw(
    logger: logging.Logger,
    *,
    error_occured: bool = False,
    result_final: Optional[list[str]] = None,
    error_final: Optional[list[str]] = None,
    error_message: str = "",
) -> tuple[syscall_wrapper.AdbWrapper, mock.Mock]:
  """Creates an AdbWrapper whose syscall_wrapper is replaced with a mock."""
  adb = syscall_wrapper.AdbWrapper("SER123", logger)
  sw = mock.Mock(spec=syscall_wrapper.SyscallWrapper)
  sw.error_occured = error_occured
  sw.result_final = [] if result_final is None else list(result_final)
  sw.error_final = [] if error_final is None else list(error_final)
  sw.error_message = error_message
  adb.syscall_wrapper = sw
  return adb, sw


# --- SyscallWrapper -----------------------------------------------------------


def test_call_returnable_command_success_and_reset(logger: logging.Logger):
  """Captures stripped non-empty stdout lines and resets state between calls."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.error_final = ["stale"]
  cmd1 = [sys.executable, "-c", "print('  alpha  '); print(''); print('beta')"]
  sw.call_returnable_command(cmd1)

  assert sw.last_command == cmd1
  assert sw.return_code == 0
  assert sw.error_occured is False
  assert sw.error_message == ""
  assert sw.error_final == []
  assert sw.result_final == ["alpha", "beta"]

  cmd2 = [sys.executable, "-c", "print('only')"]
  sw.call_returnable_command(cmd2)

  assert sw.last_command == cmd2
  assert sw.return_code == 0
  assert sw.result_final == ["only"]


def test_call_returnable_command_respects_cwd(
    logger: logging.Logger, tmp_path: Path
):
  """Passes cwd through to the child process."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.call_returnable_command(
      [sys.executable, "-c", "import os; print(os.getcwd())"],
      cwd=str(tmp_path),
  )

  assert sw.error_occured is False
  assert os.path.realpath(sw.result_final[0]) == os.path.realpath(str(tmp_path))


def test_call_returnable_command_nonzero_captures_stderr(
    logger: logging.Logger,
):
  """Records return code, error flag, and stripped stderr lines on failure."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.call_returnable_command([
      sys.executable,
      "-c",
      "import sys; print('out'); sys.stderr.write('err1\\n\\nerr2\\n');"
      " sys.exit(3)",
  ])

  assert sw.return_code == 3
  assert sw.error_occured is True
  assert sw.result_final == ["out"]
  assert sw.error_final == ["err1", "err2"]
  assert sw.error_message == "err1\nerr2"


def test_call_returnable_command_keeps_stderr_on_zero_exit(
    logger: logging.Logger,
):
  """Preserves stderr lines in error_final even when the command exits 0."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.call_returnable_command([
      sys.executable,
      "-c",
      "import sys; sys.stderr.write('warn1\\n\\nwarn2\\n')",
  ])

  assert sw.return_code == 0
  assert sw.error_occured is False
  assert sw.error_message == ""
  assert sw.error_final == ["warn1", "warn2"]


def test_call_returnable_command_replaces_invalid_utf8(logger: logging.Logger):
  """Decodes invalid UTF-8 bytes in stdout and stderr with replacement chars."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.call_returnable_command([
      sys.executable,
      "-c",
      "import sys; sys.stdout.buffer.write(b'ok\\xff\\n');"
      " sys.stderr.buffer.write(b'bad\\xfe\\n'); sys.exit(1)",
  ])

  assert sw.error_occured is True
  assert sw.result_final == ["ok\ufffd"]
  assert sw.error_message == "bad\ufffd"


def test_call_returnable_command_large_stderr_does_not_deadlock(
    logger: logging.Logger,
):
  """Drains stdout and stderr concurrently even past typical OS pipe buffers."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.call_returnable_command([
      sys.executable,
      "-c",
      "import sys;"
      " sys.stderr.buffer.write(b'e' * 262144 + b'\\n');"
      " sys.stdout.buffer.write(b'o' * 262144 + b'\\n');"
      " sys.exit(2)",
  ])

  assert sw.return_code == 2
  assert sw.error_occured is True
  assert sw.result_final == ["o" * 262144]
  assert sw.error_message == "e" * 262144


def test_call_returnable_command_keyboard_interrupt_kills_child(
    logger: logging.Logger,
):
  """Kills and reaps the child and preserves the interrupt error message."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  proc = _make_cm_proc(returncode=-9)
  proc.communicate.side_effect = KeyboardInterrupt

  with mock.patch("syscall_wrapper.subprocess.Popen", return_value=proc):
    sw.call_returnable_command(["sleep", "60"])

  proc.kill.assert_called_once_with()
  proc.wait.assert_called_once_with()
  assert sw.return_code == -9
  assert sw.error_occured is True
  assert sw.error_final == []
  assert sw.error_message == "Terminated by keyboard interrupt."


def test_call_returnable_command_base_exception_kills_and_reraises(
    logger: logging.Logger,
):
  """Kills and reaps the child before re-raising non-KeyboardInterrupt exits."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  proc = _make_cm_proc()
  proc.communicate.side_effect = termination.Terminated()

  with mock.patch("syscall_wrapper.subprocess.Popen", return_value=proc):
    with pytest.raises(termination.Terminated):
      sw.call_returnable_command(["sleep", "60"])

  proc.kill.assert_called_once_with()
  proc.wait.assert_called_once_with()


def test_call_returnable_command_ignore_output_waits_for_exit(
    logger: logging.Logger, tmp_path: Path
):
  """Resets state and returns only after the child process exits."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.result_final = ["stale"]
  marker = tmp_path / "done"
  cmd = [
      sys.executable,
      "-c",
      "import pathlib, sys, time; time.sleep(0.2);"
      " pathlib.Path(sys.argv[1]).touch()",
      str(marker),
  ]

  sw.call_returnable_command_ignore_output(cmd)

  assert marker.exists()
  assert sw.last_command == cmd
  assert sw.result_final == []


def test_call_non_returnable_command_stops_on_match(logger: logging.Logger):
  """Stops, kills, and reaps the child once terminate returns a truthy value."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  proc = _make_cm_proc()
  proc.stdout.readline.side_effect = [
      b"ignore\n",
      b"   \n",
      b"  MATCH /data/out  \n",
  ]

  def terminate(line: str, _log: logging.Logger):
    return line.split()[-1] if line.startswith("MATCH ") else None

  with mock.patch("syscall_wrapper.subprocess.Popen", return_value=proc):
    sw.call_non_returnable_command(["adb", "logcat"], terminate)

  assert sw.error_occured is False
  assert sw.intermediate_result == ["ignore", "MATCH /data/out"]
  assert sw.result_final == ["/data/out"]
  proc.kill.assert_called_once_with()
  proc.wait.assert_called_once_with()


def test_call_non_returnable_command_reads_buffered_line_after_exit(
    logger: logging.Logger,
):
  """Drains buffered stdout lines even when poll() reports the child exited."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  proc = _make_cm_proc(returncode=0)
  proc.poll.return_value = 0
  proc.stdout.readline.side_effect = [
      b"ignore\n",
      b"MATCH /data/final\n",
      b"",
  ]

  with mock.patch("syscall_wrapper.subprocess.Popen", return_value=proc):
    sw.call_non_returnable_command(
        ["adb", "logcat"],
        lambda line, _log: line.split()[-1]
        if line.startswith("MATCH ")
        else None,
    )

  assert sw.error_occured is False
  assert sw.intermediate_result == ["ignore", "MATCH /data/final"]
  assert sw.result_final == ["/data/final"]
  proc.kill.assert_called_once_with()
  proc.wait.assert_called_once_with()


def test_call_non_returnable_command_eof_without_match(logger: logging.Logger):
  """Returns cleanly with empty result_final when stdout reaches EOF."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  sw.call_non_returnable_command(
      [sys.executable, "-c", "print('nope')"],
      lambda _l, _log: None,
  )

  assert sw.error_occured is False
  assert sw.intermediate_result == ["nope"]
  assert sw.result_final == []


def test_call_non_returnable_command_keyboard_interrupt(
    logger: logging.Logger,
):
  """Marks the command interrupted and reaps the child on KeyboardInterrupt."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  proc = _make_cm_proc()
  proc.stdout.readline.side_effect = KeyboardInterrupt

  with mock.patch("syscall_wrapper.subprocess.Popen", return_value=proc):
    sw.call_non_returnable_command(["adb", "logcat"], lambda _l, _log: None)

  assert sw.error_occured is True
  assert sw.error_message == "Execution interrupted by keyboard."
  proc.kill.assert_called_once_with()
  proc.wait.assert_called_once_with()


def test_call_non_returnable_command_base_exception_kills_and_reraises(
    logger: logging.Logger,
):
  """Kills and reaps the child before re-raising non-KeyboardInterrupt exits."""
  sw = syscall_wrapper.SyscallWrapper(logger)
  proc = _make_cm_proc()
  proc.stdout.readline.side_effect = termination.Terminated()

  with mock.patch("syscall_wrapper.subprocess.Popen", return_value=proc):
    with pytest.raises(termination.Terminated):
      sw.call_non_returnable_command(["adb", "logcat"], lambda _l, _log: None)

  proc.kill.assert_called_once_with()
  proc.wait.assert_called_once_with()


# --- AdbWrapper ---------------------------------------------------------------


def test_adb_wrapper_init_and_get_result(logger: logging.Logger):
  """Initializes serial-scoped command prefixes and exposes syscall results."""
  adb = syscall_wrapper.AdbWrapper("SER123", logger)

  assert adb.device_serial_number == "SER123"
  assert adb.adb_command == ["adb", "-s", "SER123"]
  assert adb.adb_shell_command == ["adb", "-s", "SER123", "shell"]

  adb.syscall_wrapper.result_final = ["line1", "line2"]
  assert adb.get_result() == ["line1", "line2"]


def test_adb_wrapper_default_logger_initializes_syscall_wrapper():
  """Initializes syscall_wrapper when logger is omitted and avoids duplicates."""
  mod_logger = logging.getLogger("syscall_wrapper")
  orig_handlers = list(mod_logger.handlers)
  orig_level = mod_logger.level
  mod_logger.handlers.clear()
  try:
    adb1 = syscall_wrapper.AdbWrapper("SER123")
    adb2 = syscall_wrapper.AdbWrapper("SER456")

    assert isinstance(adb1.syscall_wrapper, syscall_wrapper.SyscallWrapper)
    assert isinstance(adb2.syscall_wrapper, syscall_wrapper.SyscallWrapper)
    assert adb1.get_result() == []
    assert adb1.error_message == ""
    assert mod_logger.level == logging.WARNING
    assert len(mod_logger.handlers) == 1
  finally:
    mod_logger.handlers[:] = orig_handlers
    mod_logger.setLevel(orig_level)


def test_adb_wrapper_error_message_delegates_to_syscall_wrapper(
    logger: logging.Logger,
):
  """Reads, writes, and resets error_message through syscall_wrapper."""
  adb = syscall_wrapper.AdbWrapper("SER123", logger)
  assert adb.error_message == ""

  adb.syscall_wrapper.error_message = "device offline"
  assert adb.error_message == "device offline"

  adb.error_message = "custom failure"
  assert adb.syscall_wrapper.error_message == "custom failure"

  adb.syscall_wrapper.reset()
  assert adb.error_message == ""


@pytest.mark.parametrize("error_occured,expected", [(False, True), (True, False)])
def test_start_server(
    logger: logging.Logger, error_occured: bool, expected: bool
):
  """Invokes `adb start-server` and returns True iff no error occurred."""
  sw = mock.Mock()
  sw.error_occured = error_occured
  sw.error_message = "boom" if error_occured else ""

  with mock.patch("syscall_wrapper.SyscallWrapper", return_value=sw):
    assert syscall_wrapper.AdbWrapper.start_server(logger) is expected

  sw.call_returnable_command.assert_called_once_with(["adb", "start-server"])


def test_devices_parses_ready_and_unauthorized(logger: logging.Logger):
  """Parses device metadata and unauthorized entries from `adb devices -l`."""
  sw = mock.Mock()
  sw.error_occured = False
  sw.result_final = [
      "List of devices attached",
      "SER1 device usb:1-1 product:panther model:Pixel_7 device:panther"
      " transport_id:2",
      "SER2 unauthorized usb:1-2 transport_id:3",
  ]

  with mock.patch("syscall_wrapper.SyscallWrapper", return_value=sw):
    devices = syscall_wrapper.AdbWrapper.devices(logger)

  sw.call_returnable_command.assert_called_once_with(["adb", "devices", "-l"])
  assert len(devices) == 2

  assert devices[0].serial_number == "SER1"
  assert devices[0].product_name == "panther"
  assert devices[0].model_name == "Pixel_7"
  assert devices[0].device_name == "panther"
  assert devices[0].transport_id == "2"
  assert devices[0].unauthorized is False

  assert devices[1].serial_number == "SER2"
  assert devices[1].unauthorized is True


def test_devices_empty_and_error(logger: logging.Logger):
  """Returns [] when no devices are attached and None on command error."""
  empty_sw = mock.Mock()
  empty_sw.error_occured = False
  empty_sw.result_final = ["List of devices attached"]
  with mock.patch("syscall_wrapper.SyscallWrapper", return_value=empty_sw):
    assert syscall_wrapper.AdbWrapper.devices(logger) == []

  err_sw = mock.Mock()
  err_sw.error_occured = True
  err_sw.error_final = ["adb failed"]
  with mock.patch("syscall_wrapper.SyscallWrapper", return_value=err_sw):
    assert syscall_wrapper.AdbWrapper.devices(logger) is None


def test_devices_skips_daemon_banner_and_checks_state_column(
    logger: logging.Logger,
):
  """Skips lines before the header, short lines, and non-state substrings."""
  sw = mock.Mock()
  sw.error_occured = False
  sw.result_final = [
      "* daemon not running; starting now at tcp:5037",
      "* daemon started successfully",
      "List of devices attached",
      "MALFORMED_SINGLE_TOKEN",
      "SER1 device model:unauthorized_edition product:test",
      "SER2 unauthorized usb:1-2",
  ]
  with mock.patch("syscall_wrapper.SyscallWrapper", return_value=sw):
    devices = syscall_wrapper.AdbWrapper.devices(logger)

  assert [(d.serial_number, d.unauthorized) for d in devices] == [
      ("SER1", False),
      ("SER2", True),
  ]

  no_header_sw = mock.Mock()
  no_header_sw.error_occured = False
  no_header_sw.result_final = ["* daemon started successfully"]
  with mock.patch("syscall_wrapper.SyscallWrapper", return_value=no_header_sw):
    assert syscall_wrapper.AdbWrapper.devices(logger) == []


@pytest.mark.parametrize(
    "action_name,extra_string,expected_tail",
    [
        (None, None, ["-n", "com.pkg/com.pkg.Main"]),
        (
            "android.intent.action.VIEW",
            None,
            ["-a", "android.intent.action.VIEW", "-n", "com.pkg/com.pkg.Main"],
        ),
        (
            "android.intent.action.VIEW",
            ("k", "v"),
            [
                "-a",
                "android.intent.action.VIEW",
                "--es",
                "k",
                "v",
                "-n",
                "com.pkg/com.pkg.Main",
            ],
        ),
        # extra_string is only attached when action_name is also given.
        (None, ("k", "v"), ["-n", "com.pkg/com.pkg.Main"]),
    ],
)
def test_am_start_builds_command(
    logger: logging.Logger,
    action_name: Optional[str],
    extra_string: Optional[tuple[str, str]],
    expected_tail: list[str],
):
  """Builds `adb shell am start` arguments for optional action and extras."""
  adb, sw = _mock_adb_with_sw(logger)
  assert adb.am_start("com.pkg", "com.pkg.Main", action_name, extra_string)
  sw.call_returnable_command.assert_called_once_with(
      ["adb", "-s", "SER123", "shell", "am", "start"] + expected_tail
  )


def test_am_start_returns_false_on_error(logger: logging.Logger):
  """Returns False when `am start` reports an error."""
  adb, _ = _mock_adb_with_sw(logger, error_occured=True, error_message="err")
  assert adb.am_start("com.pkg", "com.pkg.Main") is False


def test_am_start_checks_stderr_on_zero_exit(logger: logging.Logger):
  """Fails on exit-0 stderr lines starting with Error, ignoring warnings."""
  err_adb, err_sw = _mock_adb_with_sw(
      logger,
      error_occured=False,
      error_final=[
          "Error type 3",
          "Error: Activity class {com.pkg/com.pkg.Main} does not exist.",
      ],
  )
  assert err_adb.am_start("com.pkg", "com.pkg.Main") is False
  assert err_sw.error_occured is True
  assert err_adb.error_message == (
      "Error type 3\n"
      "Error: Activity class {com.pkg/com.pkg.Main} does not exist."
  )

  warn_adb, warn_sw = _mock_adb_with_sw(
      logger,
      error_occured=False,
      error_final=[
          "Warning: Activity not started, its current task has been brought"
          " to the front",
      ],
  )
  assert warn_adb.am_start("com.pkg", "com.pkg.Main") is True
  assert warn_sw.error_occured is False
  assert warn_adb.error_message == ""


def test_logcat_clear(logger: logging.Logger):
  """Clears logcat using call_returnable_command_ignore_output."""
  adb, sw = _mock_adb_with_sw(logger)
  adb.logcat_clear()
  sw.call_returnable_command_ignore_output.assert_called_once_with(
      ["adb", "-s", "SER123", "logcat", "-c"]
  )


@pytest.mark.parametrize(
    "patterns,expected_cmd",
    [
        (["HUBBLE:W", "*:S"], ["adb", "-s", "SER123", "logcat", "HUBBLE:W", "*:S"]),
        (None, ["adb", "-s", "SER123", "logcat"]),
    ],
)
def test_logcat_find_returns_first_result(
    logger: logging.Logger,
    patterns: Optional[list[str]],
    expected_cmd: list[str],
):
  """Passes filter patterns to `adb logcat` and returns the matched value."""
  adb, sw = _mock_adb_with_sw(logger, result_final=["/sdcard/results"])
  term_fn = mock.Mock()

  assert adb.logcat_find(patterns, term_fn) == "/sdcard/results"
  sw.call_non_returnable_command.assert_called_once_with(expected_cmd, term_fn)


def test_logcat_find_returns_none_on_error(logger: logging.Logger):
  """Returns None when call_non_returnable_command reports an error."""
  adb, _ = _mock_adb_with_sw(
      logger, error_occured=True, error_message="interrupted"
  )
  assert adb.logcat_find(["HUBBLE:W"], lambda _l, _log: None) is None


def test_logcat_find_returns_none_on_empty_exit(logger: logging.Logger):
  """Returns None instead of IndexError when logcat exits without a match."""
  adb, _ = _mock_adb_with_sw(logger, error_occured=False, result_final=[])
  assert adb.logcat_find(["HUBBLE:W"], lambda _l, _log: None) is None


@pytest.mark.parametrize(
    "method_name,args,expected_cmd",
    [
        ("install", ("/a/b.apk",), ["adb", "-s", "SER123", "install", "/a/b.apk"]),
        ("uninstall", ("com.pkg",), ["adb", "-s", "SER123", "uninstall", "com.pkg"]),
        (
            "shell",
            (["pm", "list", "packages"],),
            ["adb", "-s", "SER123", "shell", "pm", "list", "packages"],
        ),
        (
            "pull",
            ("/dev/x", "/host/y"),
            ["adb", "-s", "SER123", "pull", "/dev/x", "/host/y"],
        ),
        (
            "push",
            ("/host/y", "/dev/x"),
            ["adb", "-s", "SER123", "push", "/host/y", "/dev/x"],
        ),
        (
            "backup",
            ("/host/out.ab", "com.pkg"),
            ["adb", "-s", "SER123", "backup", "-f", "/host/out.ab", "com.pkg"],
        ),
    ],
)
@pytest.mark.parametrize("error_occured,expected", [(False, True), (True, False)])
def test_adb_wrapper_commands(
    logger: logging.Logger,
    method_name: str,
    args: tuple,
    expected_cmd: list[str],
    error_occured: bool,
    expected: bool,
):
  """Wires simple AdbWrapper methods to the expected adb command lines."""
  adb, sw = _mock_adb_with_sw(logger, error_occured=error_occured)
  result = getattr(adb, method_name)(*args)
  assert result is expected
  sw.call_returnable_command.assert_called_once_with(expected_cmd)


if __name__ == "__main__":
  sys.exit(pytest.main([__file__]))
