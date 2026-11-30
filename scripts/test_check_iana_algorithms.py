import tempfile
import unittest
from pathlib import Path

from check_iana_algorithms import check_iana_source


SAMPLE_XML = """<?xml version='1.0' encoding='UTF-8'?>
<registry xmlns="http://www.iana.org/assignments" id="cose">
  <registry id="algorithms">
    <record><name>Reserved</name><value>0</value></record>
    <record><name>ML-DSA-44</name><value>-48</value></record>
  </registry>
  <registry id="header-parameters">
    <record><name>Reserved</name><label>0</label></record>
    <record><name>alg</name><label>1</label></record>
    <record><name>Unassigned</name><label>18-21</label></record>
    <record><name>x5ts</name><label>261</label></record>
  </registry>
  <registry id="header-algorithm-parameters">
    <record><name>ephemeral key</name><label>-1</label></record>
  </registry>
  <registry id="key-common-parameters">
    <record><name>Reserved</name><label>0</label></record>
    <record><name>kty</name><label>1</label></record>
  </registry>
  <registry id="key-type">
    <record><name>Reserved</name><value>0</value></record>
    <record><name>AKP</name><value>7</value></record>
  </registry>
  <registry id="key-type-parameters">
    <record><keytype>7</keytype><name>pub</name><label>-1</label></record>
    <record><keytype>7</keytype><name>priv</name><label>-2</label></record>
  </registry>
</registry>
"""

SAMPLE_IANA_RS = """
pub const AlgorithmReserved: i64 = 0;
pub const AlgorithmML_DSA_44: i64 = -48;
pub const HeaderParameterReserved: i64 = 0;
pub const HeaderParameterAlg: i64 = 1;
pub const HeaderParameterX5Ts: i64 = 261;
pub const HeaderAlgorithmParameterEphemeralKey: i64 = -1;
pub const KeyParameterReserved: i64 = 0;
pub const KeyParameterKty: i64 = 1;
pub const KeyTypeReserved: i64 = 0;
pub const KeyTypeAKP: i64 = 7;
pub const AKPKeyParameterPub: i64 = -1;
pub const AKPKeyParameterPriv: i64 = -2;
"""


class CheckIanaAlgorithmsTests(unittest.TestCase):
    def test_matching_registries_succeed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "cose.xml"
            iana_path = Path(tmp) / "iana.rs"
            xml_path.write_text(SAMPLE_XML, encoding="utf-8")
            iana_path.write_text(SAMPLE_IANA_RS, encoding="utf-8")

            errors, summary = check_iana_source(xml_path, iana_path)
            self.assertEqual(errors, [])
            self.assertIn("1 algorithms", summary)
            self.assertIn("2 header parameters", summary)
            self.assertIn("2 key type parameters", summary)

    def test_missing_header_parameter_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "cose.xml"
            iana_path = Path(tmp) / "iana.rs"
            xml_path.write_text(SAMPLE_XML, encoding="utf-8")
            iana_path.write_text(
                SAMPLE_IANA_RS.replace("pub const HeaderParameterX5Ts: i64 = 261;\n", ""),
                encoding="utf-8",
            )

            errors, _ = check_iana_source(xml_path, iana_path)
            self.assertIn("missing IANA COSE header parameter 261: x5ts", errors)

    def test_missing_akp_key_type_and_params_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "cose.xml"
            iana_path = Path(tmp) / "iana.rs"
            xml_path.write_text(SAMPLE_XML, encoding="utf-8")
            iana_path.write_text(
                SAMPLE_IANA_RS.replace("pub const KeyTypeAKP: i64 = 7;\n", "").replace(
                    "pub const AKPKeyParameterPriv: i64 = -2;\n", ""
                ),
                encoding="utf-8",
            )

            errors, _ = check_iana_source(xml_path, iana_path)
            self.assertTrue(any("COSE key type 7: AKP" in e for e in errors))
            self.assertTrue(any("COSE key type 7 parameter -2: priv" in e for e in errors))

    def test_stale_unassigned_constant_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "cose.xml"
            iana_path = Path(tmp) / "iana.rs"
            xml_path.write_text(SAMPLE_XML, encoding="utf-8")
            iana_path.write_text(
                SAMPLE_IANA_RS + "pub const AlgorithmHPKE_0: i64 = 35;\n",
                encoding="utf-8",
            )

            errors, _ = check_iana_source(xml_path, iana_path)
            self.assertTrue(any("stale or unassigned COSE algorithm constant 35" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
