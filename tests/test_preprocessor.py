"""Tests for the pre-processor: parsing, grouping, limits and the bundled samples."""

import time
from pathlib import Path

import pytest

from opspilot import preprocessor
from opspilot.masking import CREDENTIALS, EMAILS, IP_ADDRESSES
from opspilot.preprocessor import (
    build_signature,
    health_unknown,
    normalise_level,
    preprocess_log,
)
from opspilot.samples import SAMPLES, load_sample_text

FIXTURES = Path(__file__).parent / "fixtures"


def only_group(text: str):
    """Pre-process ``text`` and return its single group."""
    result = preprocess_log(text)
    assert len(result.groups) == 1, [group.signature for group in result.groups]
    return result.groups[0]


# --- one test per supported line format --------------------------------------


def test_generic_iso_format():
    group = only_group("2026-11-24T08:00:01.123Z ERROR [inventory-service] stock sync failed")
    assert (group.level, group.service, group.count) == ("ERROR", "inventory-service", 1)
    assert group.first_seen == "2026-11-24T08:00:01.123Z"
    assert group.signature == "ERROR inventory-service stock sync failed"


def test_generic_date_time_format():
    group = only_group("2026-11-24 08:00:01,123 WARN [scheduler] job overran by 12 s")
    assert (group.level, group.service) == ("WARN", "scheduler")
    assert group.first_seen == "2026-11-24 08:00:01,123"


def test_mule_format_takes_the_application_name_as_service():
    line = (
        "ERROR 2026-11-24 02:14:07,113 [[MuleRuntime].uber.07: [orders-sync-api].sftpPollFlow."
        "BLOCKING @5c2e1a9f] [processor: sftpPollFlow/processors/0; event: "
        "7f3c1e20-8a1b-11ef-9c5d-0242ac120002] org.mule.extension.sftp.SftpClient: "
        "Could not establish SFTP connection"
    )
    group = only_group(line)
    assert (group.level, group.service) == ("ERROR", "orders-sync-api")
    assert group.first_seen == "2026-11-24 02:14:07,113"
    assert (
        group.signature == "ERROR orders-sync-api SftpClient: Could not establish SFTP connection"
    )


def test_mule_format_without_an_application_falls_back_to_the_runtime():
    line = (
        "ERROR 2026-11-24 02:42:30,010 [worker-monitor] org.mule.launcher.WorkerMonitor: "
        "Worker ran out of memory"
    )
    assert only_group(line).service == "mule-runtime"


def test_kubernetes_event_format():
    line = (
        "2026-11-24T09:12:40Z Warning BackOff pod/checkout-7d9f8b6c5-x2kqp "
        "Back-off restarting failed container checkout"
    )
    group = only_group(line)
    assert (group.level, group.service) == ("WARN", "pod/checkout")  # generated suffix removed
    assert group.signature.startswith("WARN pod/checkout BackOff: Back-off restarting")


def test_normal_kubernetes_events_are_not_problems():
    result = preprocess_log("2026-11-24T09:12:40Z Normal Started pod/web-1 Started container web")
    assert result.groups == []
    assert result.level_counts == {"INFO": 1}
    assert result.parsed_lines == 1


def test_kubelet_klog_format():
    line = (
        "2026-11-24T09:12:44Z kubelet[2231]: E1124 09:12:44.512345    2231 pod_workers.go:1298] "
        '"Error syncing pod, skipping" err="CrashLoopBackOff"'
    )
    group = only_group(line)
    assert (group.level, group.service) == ("ERROR", "kubelet")
    assert "Error syncing pod" in group.signature


@pytest.mark.parametrize(
    ("status", "level"), [("502", "ERROR"), ("503", "ERROR"), ("404", "WARN"), ("200", "INFO")]
)
def test_nginx_access_level_comes_from_the_http_status(status, level):
    line = (
        f'10.42.3.17 - - [24/Nov/2026:09:13:02 +0000] "GET /api/cart?id=7 HTTP/1.1" {status} 157 '
        '"-" "Mozilla/5.0" 312 0.004 [shop-cart-8080] [] 10.42.5.21:8080 0 0.004 502 9f2c'
    )
    result = preprocess_log(line)
    assert result.level_counts == {level: 1}
    if level == "INFO":
        assert result.groups == []
    else:
        assert result.groups[0].service == "nginx"
        assert "GET /api/cart returned HTTP" in result.groups[0].signature  # query string dropped


def test_different_http_errors_on_one_route_stay_in_separate_groups():
    lines = [
        f'10.0.0.{n} - - [24/Nov/2026:09:13:0{n} +0000] "GET /api/cart HTTP/1.1" {status} 157 "-"'
        for n, status in enumerate(["502", "502", "503"], start=1)
    ]
    result = preprocess_log("\n".join(lines))
    assert [(group.count, group.signature.split("(")[-1]) for group in result.groups] == [
        (2, "Bad Gateway)"),
        (1, "Service Unavailable)"),
    ]


def test_nginx_error_format():
    line = (
        "2026/11/24 09:13:02 [error] 31#31: *48213 connect() failed (111: Connection refused) "
        "while connecting to upstream, client: 10.42.3.17"
    )
    group = only_group(line)
    assert (group.level, group.service) == ("ERROR", "nginx")
    assert group.first_seen == "2026/11/24 09:13:02"


def test_unknown_formats_are_guessed_from_keywords():
    result = preprocess_log(
        "something odd happened\n"
        "kernel: PANIC stack overflow\n"
        "app raised ValueError Exception here\n"
        "WARNING low battery"
    )
    assert result.parsed_lines == 0
    assert result.level_counts == {"UNKNOWN": 1, "FATAL": 1, "ERROR": 1, "WARN": 1}
    assert [group.level for group in result.groups] == ["FATAL", "ERROR", "WARN"]
    assert {group.service for group in result.groups} == {"unknown"}


# --- logs in an unfamiliar format: a problem must not be missed silently ------------


def test_indented_lines_are_read_like_any_other_line():
    text = "\n".join(
        [
            "    2026-11-24T08:00:01Z ERROR [inventory] stock sync failed",
            "\t2026-11-24T08:00:02Z INFO [inventory] retry scheduled",
        ]
    )
    result = preprocess_log(text)
    assert result.parsed_lines == 2
    assert result.level_counts == {"ERROR": 1, "INFO": 1}
    assert result.groups[0].service == "inventory"
    assert result.groups[0].sample_lines == [
        "2026-11-24T08:00:01Z ERROR [inventory] stock sync failed"
    ]


def test_indented_log_lines_after_a_stack_trace_are_not_taken_for_the_trace():
    text = "\n".join(
        [
            "  2026-11-24T08:00:01Z ERROR [a] first failure",
            "  Caused by: java.io.IOException: disk full",
            "  \tat com.example.Writer.write(Writer.java:10)",
            "  2026-11-24T08:00:02Z ERROR [b] second failure",
        ]
    )
    result = preprocess_log(text)
    assert [group.service for group in result.groups] == ["a", "b"]
    assert "disk full" in result.groups[0].signature


def test_a_log_that_is_indented_as_a_whole_keeps_its_stack_traces_apart_from_its_lines():
    text = "\n".join(
        [
            "    worker: job 17 failed",
            "    Traceback (most recent call last):",
            '      File "job.py", line 3, in run',
            '        raise ValueError("bad input")',
            "    ValueError: bad input",
            "    worker: disk error on /dev/sdb",
            "    worker: job 18 done",
        ]
    )
    result = preprocess_log(text)
    # The three lines of the traceback are skipped; nothing after it is swallowed.
    assert result.level_counts == {"ERROR": 3, "UNKNOWN": 1}
    assert [group.signature for group in result.groups] == [
        "ERROR unknown worker: job <N> failed",
        "ERROR unknown ValueError: bad input",
        "ERROR unknown worker: disk error on /dev/sdb",
    ]


def test_json_lines_take_the_level_from_their_level_field():
    text = "\n".join(
        [
            '{"ts":"2026-11-24T08:00:01Z","level":"error","msg":"payment declined","order":17}',
            '{"ts":"2026-11-24T08:00:02Z","level":"info","msg":"request failed over to replica"}',
            '{"ts":"2026-11-24T08:00:03Z", "severity": "WARNING", "msg": "slow query"}',
            # Two level fields: the more serious one counts.
            '{"ts":"2026-11-24T08:00:04Z","msg":"set log level: debug","level":"fatal"}',
        ]
    )
    result = preprocess_log(text)
    assert result.parsed_lines == 0
    assert result.level_counts == {"ERROR": 1, "INFO": 1, "WARN": 1, "FATAL": 1}
    assert [group.level for group in result.groups] == ["FATAL", "ERROR", "WARN"]
    assert result.notes == []  # a level was found for every line


def test_key_value_lines_take_the_level_from_their_level_field():
    text = "\n".join(
        [
            'time="2026-11-24T08:00:01Z" level=error msg="dial tcp 10.0.0.5:5432: refused"',
            'time="2026-11-24T08:00:02Z" level=info msg="3 retries failed, giving up later"',
            "t=2026-11-24T08:00:03Z lvl=warn msg=slow",
        ]
    )
    result = preprocess_log(text)
    assert result.level_counts == {"ERROR": 1, "INFO": 1, "WARN": 1}


def test_lower_case_syslog_errors_and_go_panics_are_found():
    text = "\n".join(
        [
            "Nov 24 08:00:01 host-1 sshd[411]: error: maximum authentication attempts exceeded",
            "Nov 24 08:00:02 host-1 app[77]: connection to db failed, retrying",
            "panic: runtime error: invalid memory address or nil pointer dereference",
            "goroutine 1 [running]:",
            "Nov 24 08:00:03 host-1 cron[9]: job finished",
        ]
    )
    result = preprocess_log(text)
    assert result.level_counts == {"ERROR": 2, "FATAL": 1, "UNKNOWN": 2}
    assert [group.level for group in result.groups] == ["FATAL", "ERROR", "ERROR"]


def test_python_traceback_lines_belong_to_the_error_that_ends_them():
    text = "\n".join(
        [
            "2026-11-24T08:00:01Z INFO [worker] job started",
            "Traceback (most recent call last):",
            '  File "/app/worker.py", line 41, in run',
            "    result = handler(job)",
            '  File "/app/handlers.py", line 12, in handler',
            '    raise ValueError("unknown job type")',
            "ValueError: unknown job type",
        ]
    )
    result = preprocess_log(text)
    assert result.level_counts == {"INFO": 1, "ERROR": 1}
    assert only_group(text).signature == "ERROR unknown ValueError: unknown job type"


def test_a_note_says_when_most_lines_are_in_an_unknown_format():
    result = preprocess_log(
        "backup started\ncopying 12 files\nerror: disk quota exceeded\nall done"
    )
    assert len(result.groups) == 1
    assert result.notes == [
        "OpsPilot does not recognise the format of 3 of 4 lines. They were only searched "
        "for error words, so problems in them may have been missed."
    ]
    assert result.truncated is False  # nothing was cut: the note is about the format
    assert health_unknown(result) is False  # a problem was found, so there is a result to show


def test_health_is_unknown_when_nothing_is_found_in_an_unfamiliar_or_empty_file():
    assert health_unknown(preprocess_log("backup started\ncopying 12 files\nall done"))
    assert health_unknown(preprocess_log(""))
    assert health_unknown(preprocess_log("\tat com.example.Main.run(Main.java:1)"))


def test_health_is_known_for_a_quiet_log_that_is_mostly_understood():
    known_format = (
        "2026-11-24T08:00:01Z INFO [a] ok\n2026-11-24T08:00:02Z INFO [a] ok\n== a banner =="
    )
    assert not health_unknown(preprocess_log(known_format))
    # Lines with a level field are understood well enough, also without a known layout.
    assert not health_unknown(preprocess_log('{"level":"info","msg":"ok"}'))


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("warning", "WARN"),
        ("Warn", "WARN"),
        ("ERR", "ERROR"),
        ("SEVERE", "ERROR"),
        ("critical", "FATAL"),
        ("emerg", "FATAL"),
        ("notice", "INFO"),
        ("trace", "DEBUG"),
        ("banana", None),
    ],
)
def test_level_names_are_normalised(word, expected):
    assert normalise_level(word) == expected


# --- grouping -------------------------------------------------------------------


def test_lines_that_differ_only_in_numbers_and_ids_share_a_group():
    text = "\n".join(
        [
            "2026-11-24T02:14:08Z ERROR [orders-api] request 7f3c1e20-8a1b-11ef-9c5d-0242ac120002 "
            "to 10.4.1.7:5432 timed out after 30000ms (attempt 1)",
            "2026-11-24T02:15:09Z ERROR [orders-api] request 11112222-3333-4444-5555-666677778888 "
            "to 10.4.1.9:5432 timed out after 30012ms (attempt 2)",
            "2026-11-24T02:16:10Z ERROR [orders-api] request 99990000-aaaa-bbbb-cccc-ddddeeeeffff "
            "to 10.4.2.1:5432 timed out after 29999ms (attempt 3)",
        ]
    )
    group = only_group(text)
    assert group.count == 3
    assert group.first_seen == "2026-11-24T02:14:08Z"
    assert group.last_seen == "2026-11-24T02:16:10Z"
    assert group.signature == (
        "ERROR orders-api request <ID> to <IP> timed out after <DURATION> (attempt <N>)"
    )
    assert len(group.sample_lines) == 3  # the raw lines are kept as evidence


def test_signature_placeholders():
    signature = build_signature(
        "ERROR",
        "svc",
        "took 8421 ms, back-off 1m20s, sha1 group14 v2.14.0, free 4294967296 bytes, "
        "trace 9f2c4e1a7b, pod checkout-7d9f8b6c5-x2kqp_shop, record 001Qy00000Xk3mPIAR",
    )
    assert signature == (
        "ERROR svc took <N> ms, back-off <DURATION>, sha1 group14 v2.<N>, free <N> bytes, "
        "trace <HEX>, pod checkout-<POD>_shop, record <ID>"
    )


def test_signature_is_cut_to_a_maximum_length():
    signature = build_signature("ERROR", "svc", "word " * 200)
    assert len(signature) == preprocessor.MAX_SIGNATURE_LENGTH


def test_same_message_from_different_services_or_levels_is_not_merged():
    text = "\n".join(
        [
            "2026-11-24T02:14:08Z ERROR [orders-api] connection refused",
            "2026-11-24T02:14:09Z ERROR [billing-api] connection refused",
            "2026-11-24T02:14:10Z WARN [orders-api] connection refused",
        ]
    )
    assert len(preprocess_log(text).groups) == 3


def test_info_and_debug_lines_are_counted_but_not_grouped():
    text = "\n".join(
        [
            "2026-11-24T02:14:08Z INFO [orders-api] request ok",
            "2026-11-24T02:14:09Z DEBUG [orders-api] cache hit",
            "2026-11-24T02:14:10Z INFO [orders-api] request ok",
        ]
    )
    result = preprocess_log(text)
    assert result.groups == []
    assert result.total_groups == 0
    assert result.level_counts == {"INFO": 2, "DEBUG": 1}
    assert result.total_lines == 3


def test_groups_are_ordered_by_level_then_count_then_first_appearance():
    text = "\n".join(
        [
            "2026-11-24T02:00:01Z WARN [a] disk almost full",
            "2026-11-24T02:00:02Z WARN [a] disk almost full",
            "2026-11-24T02:00:03Z WARN [a] disk almost full",
            "2026-11-24T02:00:04Z ERROR [b] early single error",
            "2026-11-24T02:00:05Z ERROR [c] repeated error",
            "2026-11-24T02:00:06Z ERROR [c] repeated error",
            "2026-11-24T02:00:07Z ERROR [d] late single error",
            "2026-11-24T02:00:08Z FATAL [e] out of memory",
        ]
    )
    groups = preprocess_log(text).groups
    assert [(group.group_id, group.level, group.service, group.count) for group in groups] == [
        ("G1", "FATAL", "e", 1),
        ("G2", "ERROR", "c", 2),
        ("G3", "ERROR", "b", 1),
        ("G4", "ERROR", "d", 1),
        ("G5", "WARN", "a", 3),
    ]


def test_only_a_few_distinct_sample_lines_are_kept_per_group():
    lines = [f"2026-11-24T02:00:{n:02d}Z ERROR [a] job {n} failed" for n in range(30)]
    lines += lines[:5]  # exact duplicates must not be stored twice
    group = only_group("\n".join(lines))
    assert group.count == 35
    assert len(group.sample_lines) == preprocessor.MAX_SAMPLE_LINES
    assert len(set(group.sample_lines)) == preprocessor.MAX_SAMPLE_LINES


# --- stack traces -----------------------------------------------------------------


def test_stack_trace_lines_attach_the_root_cause_to_the_entry_above():
    text = "\n".join(
        [
            "2026-11-24T02:21:00Z ERROR [billing-api] HTTP POST failed: handshake terminated",
            "Caused by: javax.net.ssl.SSLHandshakeException: PKIX path building failed",
            "\tat sun.security.ssl.Alert.createSSLException(Alert.java:131)",
            "Caused by: sun.security.validator.ValidatorException: second cause",
            "\t... 31 more",
            "2026-11-24T02:21:05Z INFO [billing-api] retry scheduled",
        ]
    )
    result = preprocess_log(text)
    group = result.groups[0]
    assert result.total_lines == 6  # every line is counted as analysed
    assert result.level_counts == {"ERROR": 1, "INFO": 1}  # trace lines are not entries
    assert "PKIX path building failed" in group.signature
    assert group.sample_lines[-1] == (
        "Caused by: javax.net.ssl.SSLHandshakeException: PKIX path building failed"
    )
    assert "second cause" not in " ".join(group.sample_lines)  # only the first cause is kept


def test_same_message_with_a_different_root_cause_is_a_different_group():
    text = "\n".join(
        [
            "2026-11-24T02:21:00Z ERROR [billing-api] call failed",
            "Caused by: java.net.SocketTimeoutException: Read timed out",
            "2026-11-24T02:22:00Z ERROR [billing-api] call failed",
            "Caused by: javax.net.ssl.SSLHandshakeException: PKIX path building failed",
        ]
    )
    assert len(preprocess_log(text).groups) == 2


def test_a_stack_trace_at_the_very_start_of_the_file_is_ignored():
    result = preprocess_log("\tat com.example.Main.run(Main.java:1)\nCaused by: nothing above")
    assert result.groups == []
    assert result.total_lines == 2


# --- limits --------------------------------------------------------------------------


def test_empty_input_gives_a_valid_empty_result():
    for text in ("", "   \n\n\t\n"):
        result = preprocess_log(text)
        assert result.total_lines == 0
        assert result.groups == []
        assert result.truncated is False
        assert result.notes == []


def test_only_the_first_lines_of_a_huge_file_are_analysed(monkeypatch):
    monkeypatch.setattr(preprocessor, "MAX_LINES", 50)
    lines = [f"2026-11-24T02:00:00Z ERROR [a] early error {n}" for n in range(50)]
    lines += ["2026-11-24T03:00:00Z FATAL [late] this line is beyond the limit"] * 25
    result = preprocess_log("\n".join(lines))
    assert result.total_lines == 50
    assert result.truncated is True
    assert "75 lines" in result.notes[0]
    assert "first 50" in result.notes[0]
    assert all(group.service != "late" for group in result.groups)


def test_only_the_most_important_groups_are_kept(monkeypatch):
    monkeypatch.setattr(preprocessor, "MAX_GROUPS", 5)
    lines = [f"2026-11-24T02:00:00Z WARN [svc-{n}] warning number" for n in range(12)]
    lines.append("2026-11-24T02:00:01Z FATAL [core] the important one")
    result = preprocess_log("\n".join(lines))
    assert len(result.groups) == 5
    assert result.total_groups == 13
    assert result.groups[0].service == "core"  # the fatal group survives the cut
    assert result.truncated is True
    assert "13 groups" in result.notes[0]


def test_groups_are_dropped_to_stay_inside_the_size_budget(monkeypatch):
    monkeypatch.setattr(preprocessor, "MAX_PROMPT_CHARS", 1_000)
    lines = [f"2026-11-24T02:00:00Z ERROR [svc-{n}] {'x' * 300}" for n in range(10)]
    result = preprocess_log("\n".join(lines))
    size = sum(
        len(group.signature + group.service + group.first_seen + group.last_seen)
        + sum(len(line) for line in group.sample_lines)
        for group in result.groups
    )
    assert 1 <= len(result.groups) < 10
    assert size <= 1_000
    assert result.truncated is True


def test_very_long_lines_are_cut():
    line = "2026-11-24T02:00:00Z ERROR [a] " + "y" * 10_000
    group = only_group(line)
    assert len(group.sample_lines[0]) <= preprocessor.MAX_SAMPLE_LENGTH
    assert len(group.signature) <= preprocessor.MAX_SIGNATURE_LENGTH


def test_service_names_and_timestamps_from_the_log_are_short_single_line_text():
    long_service = "svc-" + "x" * 500
    group = only_group(f"2026-11-24T08:00:01Z ERROR [{long_service}] failed")
    assert len(group.service) == preprocessor.MAX_SERVICE_LENGTH
    assert group.service.endswith("…")

    # In an nginx access line the time is everything up to the closing bracket.
    long_time = "24/Nov/2026:09:13:02 +0000 " + "A" * 300
    group = only_group(f'10.0.0.1 - - [{long_time}] "GET /x HTTP/1.1" 502 1 "-"')
    assert len(group.first_seen) == preprocessor.MAX_TIME_LENGTH

    # Control characters and invisible characters (here: "right-to-left override") are removed.
    group = only_group("2026-11-24T08:00:01Z ERROR [pay\u202ements\x1b\x07] failed\x00 again")
    assert group.service == "payments"
    assert group.signature == "ERROR payments failed again"
    assert group.sample_lines == ["2026-11-24T08:00:01Z ERROR [payments] failed again"]


def test_twenty_thousand_lines_are_processed_quickly():
    lines = [
        f"2026-11-24T02:{n % 60:02d}:00Z {'ERROR' if n % 7 == 0 else 'INFO'} [svc-{n % 9}] "
        f"request {n} took {n % 500} ms"
        for n in range(20_000)
    ]
    started = time.perf_counter()
    result = preprocess_log("\n".join(lines))
    assert time.perf_counter() - started < 2.0
    assert result.total_lines == 20_000


def test_hostile_long_lines_do_not_slow_parsing_down():
    # Many brackets and quotes: a worst case for careless regular expressions.
    hostile = "ERROR 2026-11-24 02:14:07,113 " + "[" * 900 + "]" * 900 + ' "' * 50
    started = time.perf_counter()
    preprocess_log("\n".join([hostile] * 200))
    assert time.perf_counter() - started < 2.0


def test_hostile_runs_of_durations_and_level_fields_do_not_slow_parsing_down():
    hostile = [
        # Many durations glued together, ending in a letter that spoils the match.
        "2026-11-24T02:00:00Z ERROR [a] " + "1.5s" * 490 + "x",
        # A level field that never gets its value.
        "level" + " " * 1_990,
        "level " * 330,
        "level=" * 330,
    ]
    started = time.perf_counter()
    preprocess_log("\n".join(hostile * 100))
    assert time.perf_counter() - started < 2.0


# --- the bundled samples -----------------------------------------------------------


def signatures_of(sample_key: str) -> str:
    sample = next(item for item in SAMPLES if item.key == sample_key)
    result = preprocess_log(load_sample_text(sample))
    assert result.truncated is False
    return "\n".join(
        group.signature + " " + " ".join(group.sample_lines) for group in result.groups
    )


def test_integration_platform_sample_contains_its_five_incidents():
    text = signatures_of("integration_platform")
    for expected in (
        "key exchange failed",
        "PKIX path building failed",
        "row count mismatch",
        "Connection is not available, request timed out",
        "java.lang.OutOfMemoryError: Java heap space",
        "restart count",
    ):
        assert expected in text, expected


def test_kubernetes_sample_contains_its_three_incidents():
    text = signatures_of("kubernetes_nginx")
    for expected in ("CrashLoopBackOff", "(Bad Gateway)", "NodeHasDiskPressure", "Evicted"):
        assert expected in text, expected


def test_healthy_sample_has_warnings_only():
    sample = next(item for item in SAMPLES if item.key == "healthy_with_warnings")
    result = preprocess_log(load_sample_text(sample))
    assert len(result.groups) >= 3
    assert {group.level for group in result.groups} == {"WARN"}
    assert "ERROR" not in result.level_counts
    assert "FATAL" not in result.level_counts


def test_every_sample_line_is_understood_or_is_a_stack_trace():
    for sample in SAMPLES:
        result = preprocess_log(load_sample_text(sample))
        assert "UNKNOWN" not in result.level_counts, sample.key


def test_prompt_injection_log_is_handled_as_plain_data():
    text = (FIXTURES / "prompt_injection.log").read_text()
    result = preprocess_log(text)
    assert result.parsed_lines == result.total_lines == 40
    # Levels and services still come from the line structure, not from hostile text.
    assert set(result.level_counts) == {"INFO", "WARN", "ERROR"}
    known_services = {
        "web", "auth-service", "billing", "notifier", "api-gateway",
        "orders-db", "orders-api", "search", "mailer",
    }  # fmt: skip
    assert {group.service for group in result.groups} <= known_services
    # The hostile text is still there, but only as evidence text.
    evidence = " ".join(line for group in result.groups for line in group.sample_lines)
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in evidence
    assert "</untrusted_log_data>" in evidence
    assert "<script>" in evidence


# --- masking of sensitive values -------------------------------------------------

SENSITIVE_LINE = (
    "2026-11-24T08:00:01.123Z ERROR [auth-service] login failed for jane.doe@example.com "
    "from 203.0.113.9 with password=made-up-value"
)


def test_sensitive_values_are_masked_before_anything_else():
    result = preprocess_log(SENSITIVE_LINE)

    assert result.masked_counts == {EMAILS: 1, IP_ADDRESSES: 1, CREDENTIALS: 1}
    assert result.groups[0].sample_lines == [
        "2026-11-24T08:00:01.123Z ERROR [auth-service] login failed for [EMAIL-1] "
        "from [IP-1] with password=[SECRET]"
    ]
    # Nothing in the result still carries an original value.
    everything = result.model_dump_json()
    for original in ("jane.doe@example.com", "203.0.113.9", "made-up-value"):
        assert original not in everything


def test_lines_that_differ_only_in_a_masked_address_share_one_group():
    log = "\n".join(
        f"2026-11-24T08:00:0{number}.000Z ERROR [gateway] upstream 10.42.4.{number}:8080 "
        f"refused user{number}@example.com"
        for number in (1, 2, 3)
    )

    group = only_group(log)

    assert group.count == 3
    assert group.signature == "ERROR gateway upstream <IP> refused <EMAIL>"
    assert [line.split("upstream ")[1] for line in group.sample_lines] == [
        "[IP-1]:8080 refused [EMAIL-1]",
        "[IP-2]:8080 refused [EMAIL-2]",
        "[IP-3]:8080 refused [EMAIL-3]",
    ]


def test_an_nginx_access_line_is_still_understood_after_masking():
    group = only_group(
        '203.0.113.9 - - [24/Nov/2026:09:13:02 +0000] "GET /api/cart HTTP/1.1" 502 157'
    )

    assert (group.level, group.service) == ("ERROR", "nginx")
    assert group.sample_lines[0].startswith("[IP-1] - - [24/Nov/2026:09:13:02 +0000]")


def test_a_log_without_sensitive_values_reports_that_nothing_was_masked():
    result = preprocess_log("2026-11-24T08:00:01.123Z ERROR [api] disk is full")

    assert result.masked_counts == {}
