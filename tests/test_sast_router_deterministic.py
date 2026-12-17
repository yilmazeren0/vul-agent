from __future__ import annotations

from pathlib import Path

from vul_agent.models import WorkOrder, WorkOrderKind
from vul_agent.sast.deterministic_fixers import DeterministicFixerRegistry
from vul_agent.sast.router import RouteKind, SASTRouter


def _make_sast_order(repo: Path, rel_file: str, line: int, cwe: str, category: str) -> WorkOrder:
    return WorkOrder(
        id=f"sast-{cwe}",
        repo_id="banking",
        repo_path=repo,
        kind=WorkOrderKind.SAST,
        cwe_id=cwe,
        category=category,
        sink_file=rel_file,
        sink_line=line,
    )


def test_router_separates_mechanical_cwes_from_complex_llm_cwes(tmp_path: Path):
    router = SASTRouter()
    for cwe in ("CWE-611", "CWE-330", "CWE-338", "CWE-614", "CWE-1004"):
        decision = router.route(_make_sast_order(tmp_path, "A.java", 10, cwe, "Mechanical"))
        assert decision.kind == RouteKind.DETERMINISTIC
        assert decision.handler_name

    for cwe in ("CWE-89", "CWE-22", "CWE-918", "CWE-78", "CWE-79", "CWE-639", "CWE-117"):
        decision = router.route(_make_sast_order(tmp_path, "A.java", 10, cwe, "Complex"))
        assert decision.kind == RouteKind.HYBRID_LLM


def test_deterministic_xxe_fixer_hardens_document_builder_and_xml_input_factory(tmp_path: Path):
    java_rel = "src/main/java/com/acme/XmlParser.java"
    java_file = tmp_path / java_rel
    java_file.parent.mkdir(parents=True)
    java_file.write_text(
        """package com.acme;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

public class XmlParser {
    public Object parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.newDocumentBuilder();
    }

    public XMLInputFactory stax() {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        return xif;
    }
}
""",
        encoding="utf-8",
    )
    registry = DeterministicFixerRegistry()
    res1 = registry.apply(_make_sast_order(tmp_path, java_rel, 8, "CWE-611", "XXE"), tmp_path)
    assert res1.applied is True
    content = java_file.read_text(encoding="utf-8")
    assert "http://apache.org/xml/features/disallow-doctype-decl" in content
    assert "dbf.setXIncludeAware(false);" in content

    # Idempotency: applying again should not duplicate setFeature lines
    before_count = content.count("disallow-doctype-decl")
    registry.apply(_make_sast_order(tmp_path, java_rel, 8, "CWE-611", "XXE"), tmp_path)
    assert java_file.read_text(encoding="utf-8").count("disallow-doctype-decl") == before_count

    res2 = registry.apply(_make_sast_order(tmp_path, java_rel, 18, "CWE-611", "XXE"), tmp_path)
    assert res2.applied is True
    content2 = java_file.read_text(encoding="utf-8")
    assert "XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES" in content2
    assert "XMLInputFactory.SUPPORT_DTD" in content2


def test_deterministic_weak_rng_fixer_converts_random_to_secure_random(tmp_path: Path):
    java_rel = "src/main/java/com/acme/OtpService.java"
    java_file = tmp_path / java_rel
    java_file.parent.mkdir(parents=True)
    java_file.write_text(
        """package com.acme;

import java.util.Random;

public class OtpService {
    public String generateOtp() {
        Random random = new Random();
        return String.format("%06d", random.nextInt(999999));
    }
}
""",
        encoding="utf-8",
    )
    res = DeterministicFixerRegistry().apply(
        _make_sast_order(tmp_path, java_rel, 7, "CWE-330", "Insecure Randomness"), tmp_path
    )
    assert res.applied is True
    updated = java_file.read_text(encoding="utf-8")
    assert "import java.security.SecureRandom;" in updated
    assert "SecureRandom random = new SecureRandom();" in updated
    assert "new Random()" not in updated


def test_deterministic_cookie_fixer_enforces_httponly_and_secure(tmp_path: Path):
    java_rel = "src/main/java/com/acme/SessionController.java"
    java_file = tmp_path / java_rel
    java_file.parent.mkdir(parents=True)
    java_file.write_text(
        """package com.acme;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;

public class SessionController {
    public void issueCookie(HttpServletResponse response, String token) {
        Cookie sessionCookie = new Cookie("SESSIONID", token);
        sessionCookie.setPath("/");
        response.addCookie(sessionCookie);
    }
}
""",
        encoding="utf-8",
    )
    res = DeterministicFixerRegistry().apply(
        _make_sast_order(tmp_path, java_rel, 10, "CWE-614", "Cookie Security"), tmp_path
    )
    assert res.applied is True
    updated = java_file.read_text(encoding="utf-8")
    assert "sessionCookie.setHttpOnly(true);" in updated
    assert "sessionCookie.setSecure(true);" in updated
