#!/usr/bin/env python3
"""Fail when assigned numeric COSE registry entries are absent from or stale in iana.rs."""

from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

NAMESPACE = {"iana": "http://www.iana.org/assignments"}
IGNORED_NAMES = {"Unassigned", "Reserved", "Reserved for Private Use"}

KEY_TYPE_PARAM_PREFIXES = {
    1: "OKPKeyParameter",
    2: "EC2KeyParameter",
    3: "RSAKeyParameter",
    4: "SymmetricKeyParameter",
    5: "HSS_LMSKeyParameter",
    6: "WalnutDSAKeyParameter",
    7: "AKPKeyParameter",
}


def parse_registry(root: ET.Element, registry_id: str, value_tag: str) -> dict[int, str]:
    registry = root.find(f".//iana:registry[@id='{registry_id}']", NAMESPACE)
    if registry is None:
        raise ValueError(f"COSE registry '{registry_id}' not found")

    assigned: dict[int, str] = {}
    for record in registry.findall("iana:record", NAMESPACE):
        raw_value = (record.findtext(f"iana:{value_tag}", namespaces=NAMESPACE) or "").strip()
        name = (record.findtext("iana:name", namespaces=NAMESPACE) or "").strip()
        try:
            number = int(raw_value)
        except ValueError:
            continue
        if name not in IGNORED_NAMES and "delegated" not in name.lower():
            assigned[number] = name
    return assigned


def parse_key_type_parameters(root: ET.Element) -> dict[int, dict[int, str]]:
    registry = root.find(".//iana:registry[@id='key-type-parameters']", NAMESPACE)
    if registry is None:
        raise ValueError("COSE registry 'key-type-parameters' not found")

    by_kty: dict[int, dict[int, str]] = {}
    for record in registry.findall("iana:record", NAMESPACE):
        raw_kty = (record.findtext("iana:keytype", namespaces=NAMESPACE) or "").strip()
        raw_label = (record.findtext("iana:label", namespaces=NAMESPACE) or "").strip()
        name = (record.findtext("iana:name", namespaces=NAMESPACE) or "").strip()
        try:
            kty = int(raw_kty)
            label = int(raw_label)
        except ValueError:
            continue
        if name not in IGNORED_NAMES:
            by_kty.setdefault(kty, {})[label] = name
    return by_kty


def extract_constants(source: str, prefix: str) -> list[tuple[str, int]]:
    pattern = rf"pub const ({prefix}\w+): i64 = (-?\d+);"
    return [(name, int(value)) for name, value in re.findall(pattern, source)]


def check_exact_set(
    label: str,
    assigned: dict[int, str],
    constants: list[tuple[str, int]],
    *,
    reserved_constant: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if reserved_constant is not None and (reserved_constant, 0) not in constants:
        errors.append(f"missing {reserved_constant} = 0 constant")

    present = {value for _, value in constants}
    if len(present) != len(constants):
        errors.append(f"duplicate numeric {label} constants found")

    missing = sorted((number, assigned[number]) for number in assigned.keys() - present)
    for number, name in missing:
        errors.append(f"missing IANA {label} {number}: {name}")

    allowed_extra = {0} if reserved_constant is not None else set()
    unexpected = sorted(present - assigned.keys() - allowed_extra)
    for number in unexpected:
        errors.append(f"stale or unassigned {label} constant {number}")

    return errors


def check_iana_source(xml_path: Path, iana_path: Path) -> tuple[list[str], str]:
    root = ET.parse(xml_path).getroot()
    source = iana_path.read_text(encoding="utf-8")

    errors: list[str] = []

    algorithms = parse_registry(root, "algorithms", "value")
    errors.extend(
        check_exact_set(
            "COSE algorithm",
            algorithms,
            extract_constants(source, "Algorithm"),
            reserved_constant="AlgorithmReserved",
        )
    )

    header_params = parse_registry(root, "header-parameters", "label")
    errors.extend(
        check_exact_set(
            "COSE header parameter",
            header_params,
            extract_constants(source, "HeaderParameter"),
            reserved_constant="HeaderParameterReserved",
        )
    )

    header_alg_params = parse_registry(root, "header-algorithm-parameters", "label")
    errors.extend(
        check_exact_set(
            "COSE header algorithm parameter",
            header_alg_params,
            extract_constants(source, "HeaderAlgorithmParameter"),
        )
    )

    key_common_params = parse_registry(root, "key-common-parameters", "label")
    errors.extend(
        check_exact_set(
            "COSE key common parameter",
            key_common_params,
            extract_constants(source, "KeyParameter"),
            reserved_constant="KeyParameterReserved",
        )
    )

    key_types = parse_registry(root, "key-type", "value")
    errors.extend(
        check_exact_set(
            "COSE key type",
            key_types,
            extract_constants(source, "KeyType"),
            reserved_constant="KeyTypeReserved",
        )
    )

    key_type_params = parse_key_type_parameters(root)
    for kty, params in sorted(key_type_params.items()):
        prefix = KEY_TYPE_PARAM_PREFIXES.get(kty)
        if prefix is None:
            errors.append(f"missing key-type-parameter prefix mapping for kty {kty}")
            continue
        errors.extend(
            check_exact_set(
                f"COSE key type {kty} parameter",
                params,
                extract_constants(source, prefix),
            )
        )

    summary = (
        f"all {len(algorithms)} algorithms, {len(header_params)} header parameters, "
        f"{len(header_alg_params)} header algorithm parameters, "
        f"{len(key_common_params)} key common parameters, {len(key_types)} key types, and "
        f"{sum(len(p) for p in key_type_params.values())} key type parameters are represented"
    )
    return errors, summary


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_iana_algorithms.py <cose.xml> <iana.rs>", file=sys.stderr)
        return 2

    try:
        errors, summary = check_iana_source(Path(sys.argv[1]), Path(sys.argv[2]))
    except ValueError as err:
        print(err, file=sys.stderr)
        return 2

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1

    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
