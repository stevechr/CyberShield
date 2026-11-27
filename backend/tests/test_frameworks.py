from app.frameworks import FRAMEWORKS,FRAMEWORK_KEYS
def test_framework_catalog_has_controls():
    assert "NIST CSF 2.0" in FRAMEWORKS
    assert len(FRAMEWORKS["NIST CSF 2.0"]) >= 5
    assert "ISO/IEC 27001:2022" in FRAMEWORKS
    assert FRAMEWORK_KEYS["iso-27001-2022"]=="ISO/IEC 27001:2022"
