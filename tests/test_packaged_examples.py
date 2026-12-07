"""Ordinary synthetic examples shared by source and installed-package checks."""

import unittest

from jsonschema import Draft202012Validator

from ihat_identity_contracts import CONTRACT_NAMES, load_contract, load_example, validate_record


class PackagedExampleTests(unittest.TestCase):
    def test_all_ten_examples_validate(self):
        self.assertEqual(len(CONTRACT_NAMES), 10)
        for name in CONTRACT_NAMES:
            with self.subTest(contract=name):
                schema = load_contract(name)
                Draft202012Validator.check_schema(schema)
                self.assertEqual(schema["$id"], f"ihat://identity/{name}/v1")
                self.assertEqual(validate_record(name, load_example(name)), [])
