# Copyright 2017-2026 DMTF. All rights reserved.
# License: BSD 3-Clause License. See LICENSE.md.

from datetime import datetime
from types import SimpleNamespace

import pytest

from redfish_interop_validator.report import html_report
from redfish_interop_validator.validate import Result


@pytest.mark.parametrize("repeat", [False, True])
@pytest.mark.parametrize("mixed_diagnostics", [False, True])
def test_report_groups_repeated_resource_failures(tmp_path, repeat, mixed_diagnostics):
    error = "Failed: required <CoolingCapacityWatts> is absent"
    message = "Warning about an earlier check\n" + error if mixed_diagnostics else error
    uris = [f"/redfish/v1/ThermalEquipment/CDUs/{index}" for index in range(1, 10)]
    specifications = [
        ("CoolingUnit", "/CoolingCapacityWatts", message, Result.FAIL, True),
        ("CoolingUnit", "/CoolingCapacityWatts", message, Result.FAIL, repeat),
        ("CoolingUnit", "/TemperatureCelsius", message, Result.FAIL, True),
        ("LeakDetector", "/CoolingCapacityWatts", message, Result.FAIL, True),
        ("CoolingUnit", "/CoolingCapacityWatts", message, Result.WARN, True),
        ("CoolingUnit", "/CoolingCapacityWatts", "Different requirement", Result.FAIL, True),
        ("CoolingUnit", "/CoolingCapacityWatts", "", Result.FAIL, True),
        ("CoolingUnit", "/CoolingCapacityWatts", "", Result.FAIL, True),
        ("", "/CoolingCapacityWatts", message, Result.FAIL, True),
    ]
    resources = {}
    for uri, (_, prop, explanation, result, validated) in zip(uris, specifications):
        resources[uri] = {
            "Validated": validated,
            "Counts": {status.name: int(status == result) for status in Result},
            "Results": {prop: {"Result": result, "Value": None, "Message": explanation}},
            "Response": SimpleNamespace(dict={}),
        }

    counts = {status.name: 0 for status in Result}
    sut = SimpleNamespace(
        _error_classes={},
        _warning_classes={},
        _service_resource_results={**counts, "Results": {}},
        _resources=resources,
        get_resource_type=lambda uri: (specifications[uris.index(uri)][0], f"v1_{uris.index(uri)}_0", None),
        rhost="offline fixture",
        username="",
        product="CDU",
        manufacturer="",
        model="",
        firmware_version="",
        pass_count=0,
        warn_count=1,
        fail_count=8 if repeat else 7,
        skip_count=0,
    )

    report = html_report(sut, tmp_path, datetime(2026, 12, 2), "test").read_text(encoding="utf-8")
    _, marker, remainder = report.partition('<section aria-label="Repeated failures">')
    if repeat:
        assert marker
        summary = remainder.split("</section>", 1)[0]
        assert summary.count("<details>") == 1
        assert "2 resources: CoolingUnit /CoolingCapacityWatts" in summary
        assert "&lt;CoolingCapacityWatts&gt;" in summary
        heading = summary.split("</summary>", 1)[0]
        if mixed_diagnostics:
            assert "2 diagnostics" in heading
            assert "Warning about an earlier check" not in heading
            assert "Warning about an earlier check<br>Failed:" in summary
        else:
            assert "Failed: required &lt;CoolingCapacityWatts&gt; is absent" in heading
        assert all(f"<code>{uri}</code>" in summary for uri in uris[:2])
        assert all(f"<code>{uri}</code>" not in summary for uri in uris[2:])
    else:
        assert not marker
    assert '<div id="resourceList">' in report
    assert f'class="resource-uri">{uris[0]}</div>' in report
    assert 'class="msg-fail"' in report
    assert 'class="resource-type">, v1_8_0</div>' in report
