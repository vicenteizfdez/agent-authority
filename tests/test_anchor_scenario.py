"""El escenario ancla, caso a caso, desde el fichero given/when/then del ejemplo."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_authority.policy.testing import Case, load_case_file, run_case

CASES_FILE = Path(__file__).parent.parent / "examples" / "payments_demo" / "anchor_cases.yaml"
SPEC, POLICY = load_case_file(CASES_FILE)


@pytest.mark.parametrize("case", SPEC.cases, ids=[c.name for c in SPEC.cases])
def test_caso_del_escenario_ancla(case: Case) -> None:
    result = run_case(SPEC, POLICY, case)
    assert result.passed, result.describe()


def test_el_ancla_explica_los_tres_motivos() -> None:
    result = run_case(SPEC, POLICY, SPEC.cases[0])
    messages = [r.message for r in result.decision.reasons]
    assert "tx 9800 > max_amount_per_tx 500" in messages
    assert "la contraparte no está en allowed_counterparties" in messages
    assert "tx 9800 > require_approval_over 200" in messages


def test_los_motivos_no_contienen_el_iban() -> None:
    for case in SPEC.cases:
        result = run_case(SPEC, POLICY, case)
        for reason in result.decision.reasons:
            assert "6666" not in reason.message
            assert "0001" not in reason.message
