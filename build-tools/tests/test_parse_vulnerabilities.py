#!/usr/bin/env python3
"""
Unit tests for build-tools/parse-vulnerabilities.py

Tests cover:
  - _version_key / _latest_fixed_version   (version sorting helpers)
  - _parse_version                         (numbers, flavour, pre-release)
  - _select_direct_version                 (direct version selection rule)
  - _cve_addressed / _format_osv_result
  - JarVulnerabilityParser._split_pkg_name (group:artifact parsing)
  - JarVulnerabilityParser._jar_filename   (PkgPath → filename)
  - JarVulnerabilityParser._classify       (findings per artifact + installed version)
  - JarVulnerabilityParser._resolve_direct (version selection per finding)
  - JarVulnerabilityParser._resolve_indirect / _unresolvable_note
  - MavenOuterJarResolver._same_major_latest
  - OsVulnerabilityParser._classify        (OS package findings)
  - Command line option validation
  - Full run() against a minimal synthetic Trivy report (JSON and report layout)
"""

import contextlib
import importlib.util as _ilu
import io
import json
import os
import sys
import tempfile
import shutil
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

# ---------------------------------------------------------------------------
# Module import (hyphen in filename requires importlib)
# ---------------------------------------------------------------------------

_spec = _ilu.spec_from_file_location(
    'parse_vulnerabilities',
    os.path.join(os.path.dirname(__file__), '..', 'parse-vulnerabilities.py'),
)
_mod = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

_version_key = _mod._version_key
_latest_fixed_version = _mod._latest_fixed_version
_parse_version = _mod._parse_version
_select_direct_version = _mod._select_direct_version
_cve_addressed = _mod._cve_addressed
_format_osv_result = _mod._format_osv_result
JarVulnerabilityParser = _mod.JarVulnerabilityParser
OsVulnerabilityParser = _mod.OsVulnerabilityParser


# ---------------------------------------------------------------------------
# Minimal synthetic Trivy report builder
# ---------------------------------------------------------------------------

def _make_report(java_vulns: list, os_vulns: list | None = None) -> dict:
    """Build the minimal Trivy JSON structure the parsers expect."""
    results = [
        {
            'Target': 'Java',
            'Class': 'lang-pkgs',
            'Type': 'jar',
            'Vulnerabilities': java_vulns,
        },
        {
            'Target': 'alpine (alpine 3.24.1)',
            'Class': 'os-pkgs',
            'Type': 'alpine',
            'Vulnerabilities': os_vulns or [],
        },
    ]
    return {
        'SchemaVersion': 2,
        'ArtifactName': 'test-image:latest',
        'Results': results,
    }


def _java_vuln(
    pkg_name: str,
    pkg_path: str,
    installed: str,
    fixed: str,
    status: str = 'fixed',
    vuln_id: str = 'CVE-2025-0001',
    severity: str = 'HIGH',
) -> dict:
    return {
        'VulnerabilityID': vuln_id,
        'PkgName': pkg_name,
        'PkgPath': pkg_path,
        'InstalledVersion': installed,
        'FixedVersion': fixed,
        'Status': status,
        'Severity': severity,
        'Title': 'Test vulnerability',
        'PrimaryURL': 'https://example.com/cve',
    }


def _os_vuln(
    pkg_name: str,
    installed: str,
    fixed: str,
    status: str = 'fixed',
    vuln_id: str = 'CVE-2025-9999',
    severity: str = 'MEDIUM',
) -> dict:
    return {
        'VulnerabilityID': vuln_id,
        'PkgName': pkg_name,
        'InstalledVersion': installed,
        'FixedVersion': fixed,
        'Status': status,
        'Severity': severity,
        'Title': 'OS test vulnerability',
        'PrimaryURL': 'https://example.com/os-cve',
    }


# ---------------------------------------------------------------------------
# _version_key
# ---------------------------------------------------------------------------

class TestVersionKey(unittest.TestCase):

    def test_numeric_comparison(self):
        self.assertLess(_version_key('1.2.3'), _version_key('1.2.10'))

    def test_final_qualifier_sorts_after_numeric(self):
        # '4.2.7.Final' should sort higher than '4.2.7'
        self.assertGreater(_version_key('4.2.7.Final'), _version_key('4.2.7'))

    def test_equal_versions(self):
        self.assertEqual(_version_key('2.21.4'), _version_key('2.21.4'))

    def test_major_version_dominates(self):
        self.assertLess(_version_key('1.99.99'), _version_key('2.0.0'))


# ---------------------------------------------------------------------------
# _latest_fixed_version
# ---------------------------------------------------------------------------

class TestLatestFixedVersion(unittest.TestCase):

    def test_single_version(self):
        self.assertEqual(_latest_fixed_version('2.21.4'), '2.21.4')

    def test_comma_separated_picks_highest(self):
        # Trivy lists are unordered — must sort numerically, not by position
        self.assertEqual(_latest_fixed_version('2.18.8, 2.21.4'), '2.21.4')

    def test_unordered_list(self):
        self.assertEqual(
            _latest_fixed_version('10.14.2.1, 10.16.1.2, 10.15.2.1'),
            '10.16.1.2',
        )

    def test_final_qualifier(self):
        self.assertEqual(
            _latest_fixed_version('4.2.15.Final, 4.1.135.Final'),
            '4.2.15.Final',
        )

    def test_empty_string(self):
        self.assertEqual(_latest_fixed_version(''), '')

    def test_whitespace_only_entries_ignored(self):
        # ' , , ' splits into [' ', ' ', ' '] — all strip to '' so the list of
        # non-empty parts is empty and the fallback returns the stripped input.
        # This is a degenerate input that never appears in real Trivy data;
        # the important invariant is that it does not raise.
        result = _latest_fixed_version(' , , ')
        self.assertIsInstance(result, str)


# ---------------------------------------------------------------------------
# JarVulnerabilityParser helpers
# ---------------------------------------------------------------------------

class TestJarParserHelpers(unittest.TestCase):

    def test_split_pkg_name_with_colon(self):
        g, a = JarVulnerabilityParser._split_pkg_name('at.yawk.lz4:lz4-java')
        self.assertEqual(g, 'at.yawk.lz4')
        self.assertEqual(a, 'lz4-java')

    def test_split_pkg_name_no_colon(self):
        g, a = JarVulnerabilityParser._split_pkg_name('standalone')
        self.assertEqual(g, '')
        self.assertEqual(a, 'standalone')

    def test_jar_filename_from_path(self):
        filename = JarVulnerabilityParser._jar_filename(
            'opt/spark/jars/lz4-java-1.11.0.jar'
        )
        self.assertEqual(filename, 'lz4-java-1.11.0.jar')

    def test_jar_filename_no_slash(self):
        filename = JarVulnerabilityParser._jar_filename('lz4-java-1.11.0.jar')
        self.assertEqual(filename, 'lz4-java-1.11.0.jar')


# ---------------------------------------------------------------------------
# _parse_version
# ---------------------------------------------------------------------------

class TestParseVersion(unittest.TestCase):

    def test_plain_numbers(self):
        parsed = _parse_version('10.16.1.2')

        self.assertEqual(parsed.numbers, (10, 16, 1, 2))
        self.assertEqual((parsed.major, parsed.minor), (10, 16))
        self.assertEqual(parsed.flavour, '')
        self.assertFalse(parsed.prerelease)

    def test_stable_qualifiers_are_neither_flavour_nor_prerelease(self):
        for version in ('4.2.16.Final', '5.0.0.RELEASE', '1.0.0.GA', '1.0.0.SP1'):
            with self.subTest(version=version):
                parsed = _parse_version(version)
                self.assertEqual(parsed.flavour, '')
                self.assertFalse(parsed.prerelease)

    def test_flavour_is_extracted(self):
        self.assertEqual(_parse_version('33.7.2-jre').flavour, 'jre')
        self.assertEqual(_parse_version('33.7.2-android').flavour, 'android')
        self.assertEqual(_parse_version('3.29.0-jdk8').flavour, 'jdk8')

    def test_prereleases_are_detected(self):
        for version in (
            '2.0.0-rc1', '3.0.0-beta.2', '1.0.0.M1', '1.0.0-SNAPSHOT', '1.0-alpha1',
            '2.1.0-ea', '1.0.0.CR2', '1.0.0-dev', '1.0.0-preview', '1.0.0-pre1',
        ):
            with self.subTest(version=version):
                self.assertTrue(_parse_version(version).prerelease)

    def test_trailing_zeros_do_not_change_value(self):
        self.assertEqual(_parse_version('2.21.0').value, _parse_version('2.21').value)
        self.assertLess(_parse_version('2.21').value, _parse_version('2.21.1').value)

    def test_unparseable_version_has_no_numbers(self):
        self.assertEqual(_parse_version('latest').numbers, ())


# ---------------------------------------------------------------------------
# _select_direct_version
# ---------------------------------------------------------------------------

def _select(installed, recommended, available, scope='major'):
    return _select_direct_version(installed, recommended, available, scope)


class TestSelectDirectVersion(unittest.TestCase):

    def test_documented_examples(self):
        """Installed 2.21.4; (recommended, published on Central, expected)."""
        examples = [
            (['2.21.6', '2.21.7', '2.21.8'], ['2.21.7', '3.0.9'], '2.21.7'),
            (['2.21.6', '2.21.7'], ['2.21.8', '3.0.9'], '2.21.8'),
            (['2.21.6', '2.21.7', '2.21.8'], ['2.21.8', '2.22.3', '3.0.9'], '2.22.3'),
            (['2.21.8', '2.22.3', '3.0.7'], ['2.21.8', '2.22.6', '3.0.5', '3.1.5'], '2.22.6'),
            (['2.21.8', '2.22.3', '3.0.7', '3.1.5'], ['2.21.8', '2.22.6', '3.0.9'], '3.0.9'),
            (['2.21.8', '2.22.3', '3.1.5'], ['2.21.8', '2.22.6', '3.0.9'], '2.22.6'),
            (['2.21.8', '2.22.3', '3.0.9'], ['2.21.8', '2.22.6', '3.1.5'], '2.22.6'),
        ]
        for number, (recommended, available, expected) in enumerate(examples, start=1):
            with self.subTest(example=number):
                self.assertEqual(_select('2.21.4', recommended, available).applied, expected)

    def test_new_major_below_the_fix_is_not_used(self):
        """3.0.5 is a new major that does not meet Trivy's 3.0.7, so stay on 2.x."""
        result = _select(
            '2.21.4', ['2.21.8', '2.22.3', '3.0.7'], ['2.22.6', '3.0.5'],
        )

        self.assertEqual(result.applied, '2.22.6')

    def test_skipped_major_is_not_a_candidate(self):
        result = _select(
            '1.4.0', ['1.4.5', '3.5.0'], ['1.4.5', '2.7.0', '3.5.0', '3.6.0'],
        )

        self.assertEqual(result.applied, '3.5.0')

    def test_minor_scope_stops_at_the_recommended_series(self):
        recommended = ['2.21.6', '2.21.7', '2.21.8']
        available = ['2.21.8', '2.22.3', '3.0.9']

        self.assertEqual(_select('2.21.4', recommended, available, 'major').applied, '2.22.3')
        self.assertEqual(_select('2.21.4', recommended, available, 'minor').applied, '2.21.8')

    def test_derby_moves_to_the_highest_in_its_major(self):
        available = ['10.15.2.1', '10.16.1.2', '10.17.1.0']

        self.assertEqual(_select('10.16.1.1', ['10.16.1.2'], available).applied, '10.17.1.0')
        self.assertEqual(
            _select('10.16.1.1', ['10.16.1.2'], available, 'minor').applied, '10.16.1.2'
        )

    def test_prereleases_are_never_selected(self):
        result = _select(
            '2.21.4', ['2.21.8'], ['2.21.8', '2.22.0-rc1', '2.22.0-SNAPSHOT', '2.22.0.M2'],
        )

        self.assertEqual(result.applied, '2.21.8')

    def test_prerelease_recommendations_are_ignored(self):
        result = _select('2.21.4', ['2.21.8', '2.23.0-rc1'], ['2.21.8', '2.22.0'])

        self.assertEqual(result.highest_recommended, '2.21.8')
        self.assertEqual(result.applied, '2.22.0')

    def test_flavour_of_the_installed_version_is_preserved(self):
        available = ['33.7.0-jre', '33.7.1-android', '33.7.2-android', '33.7.2-jre']

        result = _select('33.6.0-jre', ['33.7.2-android'], available)

        self.assertEqual(result.applied, '33.7.2-jre')

    def test_flavour_is_never_switched_when_only_the_other_is_published(self):
        result = _select('33.6.0-jre', ['33.7.2-android'], ['33.7.1-android', '33.7.2-android'])

        self.assertEqual(result.applied, '')

    def test_qualifier_versions(self):
        result = _select(
            '4.2.7.Final', ['4.2.15.Final', '4.1.135.Final'], ['4.2.15.Final', '4.2.16.Final'],
        )

        self.assertEqual(result.applied, '4.2.16.Final')

    def test_nothing_published_newer_than_installed(self):
        self.assertEqual(_select('2.21.4', ['2.21.8'], ['2.21.4', '2.20.0']).applied, '')

    def test_nothing_published(self):
        result = _select('2.21.4', ['2.21.8'], [])

        self.assertEqual(result.applied, '')
        self.assertEqual(result.highest_recommended, '2.21.8')

    def test_recommendations_not_newer_than_installed_are_ignored(self):
        result = _select('2.21.4', ['2.18.8', '2.21.4'], ['2.21.5'])

        self.assertEqual(result.applied, '')
        self.assertEqual(result.highest_recommended, '2.21.4')

    def test_no_recommendation(self):
        self.assertEqual(_select('1.0.0', [], ['1.0.1']), _mod.DirectSelection())

    def test_cap_label(self):
        recommended = ['2.21.6', '2.21.8']
        available = ['2.21.8', '2.22.3']

        self.assertEqual(_select('2.21.4', recommended, available, 'major').cap_label, '2.x')
        self.assertEqual(_select('2.21.4', recommended, available, 'minor').cap_label, '2.21.x')

    def test_highest_recommended_ignores_the_order_of_the_list(self):
        result = _select('10.16.1.1', ['10.15.2.1', '10.17.1.0', '10.16.1.2'], [])

        self.assertEqual(result.highest_recommended, '10.17.1.0')


# ---------------------------------------------------------------------------
# _cve_addressed / _format_osv_result
# ---------------------------------------------------------------------------

class TestCveAddressed(unittest.TestCase):

    RECOMMENDED = ['2.18.8', '2.21.4', '3.1.4']

    def test_meets_the_fix_in_its_own_series(self):
        self.assertTrue(_cve_addressed(self.RECOMMENDED, '2.22.3', '2.21.2'))
        self.assertTrue(_cve_addressed(self.RECOMMENDED, '2.21.4', '2.21.2'))

    def test_below_the_fix_in_its_own_series(self):
        self.assertFalse(_cve_addressed(self.RECOMMENDED, '3.0.5', '2.21.2'))

    def test_fix_in_an_older_series_does_not_count(self):
        # 2.18.8 predates the installed 2.21.2, so 2.21.3 is not known to be fixed
        self.assertFalse(_cve_addressed(self.RECOMMENDED, '2.21.3', '2.21.2'))

    def test_fix_in_another_major_does_not_count(self):
        self.assertFalse(_cve_addressed(['3.1.4'], '2.22.3', '2.21.2'))

    def test_new_major_that_meets_its_fix(self):
        self.assertTrue(_cve_addressed(self.RECOMMENDED, '3.1.5', '2.21.2'))


class TestFormatOsvResult(unittest.TestCase):

    def test_failed_query(self):
        self.assertEqual(_format_osv_result(None), 'query failed')

    def test_no_vulnerabilities(self):
        self.assertEqual(_format_osv_result([]), 'none')

    def test_lists_vulnerabilities(self):
        self.assertEqual(
            _format_osv_result(['GHSA-a (CVE-1)', 'GHSA-b']), '2 - GHSA-a (CVE-1), GHSA-b'
        )

    def test_is_capped_at_ten(self):
        text = _format_osv_result([f'GHSA-{n}' for n in range(12)])

        self.assertTrue(text.startswith('12 - GHSA-0, GHSA-1'))
        self.assertIn('GHSA-9', text)
        self.assertNotIn('GHSA-10', text)
        self.assertTrue(text.endswith('... and 2 more'))


# ---------------------------------------------------------------------------
# JarVulnerabilityParser._classify / _resolve_direct
# ---------------------------------------------------------------------------

JACKSON = 'com.fasterxml.jackson.core'
DATABIND = 'com.fasterxml.jackson.core:jackson-databind'


class FakeResolver:
    """Stands in for DirectVersionResolver without any network access."""

    def __init__(self, published=None, missing_jars=(), vulns=None, unreachable=None):
        self.published = published or {}   # (group, artifact) -> versions
        self.missing_jars = set(missing_jars)  # (group, artifact, version) with no JAR
        self.vulns = vulns or {}           # (group, artifact, version) -> list | None
        self.unreachable = unreachable     # error text; every metadata lookup fails
        self.vuln_queries = []

    def published_versions(self, group, artifact):
        if self.unreachable:
            return None
        return list(self.published.get((group, artifact), []))

    def lookup_error(self, group, artifact):
        return self.unreachable or ''

    def exists(self, group, artifact, version):
        return (group, artifact, version) not in self.missing_jars

    def known_vulns(self, group, artifact, version):
        self.vuln_queries.append((group, artifact, version))
        return self.vulns.get((group, artifact, version), [])


class _JarParserTestCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _make_parser(self, java_vulns, os_vulns=None):
        report = _make_report(java_vulns, os_vulns)
        path = os.path.join(self.tmp, 'report.json')
        with open(path, 'w') as fh:
            json.dump(report, fh)
        parser = JarVulnerabilityParser(path)
        parser._load()
        return parser

    def _classify(self, parser, skip_prefixes=None):
        return parser._classify(skip_prefixes=skip_prefixes or [])

    def _resolved(self, java_vulns, resolver=None, scope='major', show_alternative=False):
        direct, _ = self._classify(self._make_parser(java_vulns))
        JarVulnerabilityParser._resolve_direct(direct, resolver, scope, show_alternative)
        return direct


class TestJarClassify(_JarParserTestCase):
    """Tests for the direct / indirect classification logic."""

    def test_direct_fixed_becomes_fixable_finding(self):
        """Artifact name present in JAR filename + status=fixed -> fixable CVE."""
        vulns = [_java_vuln(
            pkg_name='at.yawk.lz4:lz4-java',
            pkg_path='opt/spark/jars/lz4-java-1.11.0.jar',
            installed='1.11.0',
            fixed='1.11.1',
        )]
        direct, indirect = self._classify(self._make_parser(vulns))

        self.assertEqual(len(direct), 1)
        finding = direct[0]
        self.assertEqual(finding.name, 'lz4-java')
        self.assertEqual(finding.group, 'at.yawk.lz4')
        self.assertEqual(finding.installed_version, '1.11.0')
        self.assertEqual(finding.jar_filenames, ['lz4-java-1.11.0.jar'])
        self.assertEqual(len(finding.fixable_cves), 1)
        self.assertEqual(finding.unfixed_cves, [])
        self.assertEqual(finding.applied_version, '')  # selection happens in _resolve_direct
        self.assertEqual(indirect, [])

    def test_direct_not_fixed_is_unfixed(self):
        """Artifact name in JAR filename + status!=fixed -> unfixed CVE, not patched."""
        vulns = [_java_vuln(
            pkg_name='commons-lang:commons-lang',
            pkg_path='opt/spark/jars/commons-lang-2.6.jar',
            installed='2.6',
            fixed='',
            status='affected',
        )]
        direct, _ = self._classify(self._make_parser(vulns))

        self.assertEqual(len(direct), 1)
        self.assertEqual(direct[0].fixable_cves, [])
        self.assertEqual(len(direct[0].unfixed_cves), 1)
        self.assertEqual(direct[0].unfixed_cves[0]['pkg_name'], 'commons-lang:commons-lang')

    def test_indirect_goes_to_indirect_findings(self):
        """Artifact name absent from JAR filename -> indirect finding."""
        vulns = [_java_vuln(
            pkg_name='com.fasterxml.jackson.core:jackson-core',
            pkg_path='opt/spark/jars/hadoop-client-runtime-3.5.0.jar',
            installed='2.18.6',
            fixed='2.21.4',
        )]
        direct, indirect = self._classify(self._make_parser(vulns))

        self.assertEqual(direct, [])
        self.assertEqual(len(indirect), 1)
        self.assertEqual(indirect[0].jar_filename, 'hadoop-client-runtime-3.5.0.jar')
        self.assertFalse(indirect[0].skipped)

    def test_indirect_skipped_by_prefix(self):
        """Outer JAR matching a --skip-prefixes entry -> skipped finding."""
        vulns = [_java_vuln(
            pkg_name='io.netty:netty-handler',
            pkg_path='opt/cassandra-data-migrator/cassandra-data-migrator-6.0.1.jar',
            installed='4.2.7.Final',
            fixed='4.2.15.Final',
        )]
        direct, indirect = self._classify(
            self._make_parser(vulns), skip_prefixes=['cassandra-data-migrator']
        )

        self.assertEqual(direct, [])
        self.assertEqual(len(indirect), 1)
        self.assertTrue(indirect[0].skipped)
        self.assertEqual(indirect[0].disposition, 'skipped')

    def test_duplicate_cve_entries_are_listed_once(self):
        vuln = _java_vuln(
            pkg_name='at.yawk.lz4:lz4-java',
            pkg_path='opt/spark/jars/lz4-java-1.11.0.jar',
            installed='1.11.0',
            fixed='1.11.1',
        )
        direct, _ = self._classify(self._make_parser([vuln, dict(vuln)]))

        self.assertEqual(len(direct[0].fixable_cves), 1)

    def test_each_installed_version_gets_its_own_finding(self):
        vulns = [
            _java_vuln(
                pkg_name=DATABIND, pkg_path='opt/spark/jars/jackson-databind-2.21.2.jar',
                installed='2.21.2', fixed='2.22.2', vuln_id='CVE-A',
            ),
            _java_vuln(
                pkg_name=DATABIND, pkg_path='opt/other/jars/jackson-databind-2.18.0.jar',
                installed='2.18.0', fixed='2.18.6', vuln_id='CVE-B',
            ),
        ]
        direct, _ = self._classify(self._make_parser(vulns))

        self.assertEqual({f.installed_version for f in direct}, {'2.21.2', '2.18.0'})


class TestResolveDirect(_JarParserTestCase):
    """Version selection for direct findings."""

    @staticmethod
    def _databind(installed, fixed, vuln_id='CVE-2025-0001'):
        return _java_vuln(
            pkg_name=DATABIND,
            pkg_path=f'opt/spark/jars/jackson-databind-{installed}.jar',
            installed=installed, fixed=fixed, vuln_id=vuln_id,
        )

    def test_without_a_resolver_the_recommended_version_is_used(self):
        direct = self._resolved([_java_vuln(
            'at.yawk.lz4:lz4-java', 'opt/spark/jars/lz4-java-1.11.0.jar', '1.11.0', '1.11.1',
        )])

        self.assertEqual(direct[0].applied_version, '1.11.1')
        self.assertEqual(len(direct[0].fixed_cves), 1)
        self.assertEqual(direct[0].fixed_cves[0]['target_version'], '1.11.1')
        self.assertFalse(direct[0].osv_checked)

    def test_multiple_cves_use_the_highest_recommendation(self):
        direct = self._resolved([
            self._databind('2.21.2', '2.21.4', 'CVE-2025-0001'),
            self._databind('2.21.2', '2.22.1', 'CVE-2025-0002'),
        ])

        self.assertEqual(direct[0].applied_version, '2.22.1')
        self.assertEqual(
            [c['vulnerability_id'] for c in direct[0].fixed_cves],
            ['CVE-2025-0001', 'CVE-2025-0002'],
        )
        self.assertEqual(direct[0].residual_cves, [])

    def test_unordered_recommendation_list(self):
        direct = self._resolved([_java_vuln(
            'org.apache.derby:derby', 'opt/spark/jars/derby-10.16.1.1.jar',
            '10.16.1.1', '10.14.2.1, 10.16.1.2, 10.15.2.1',
        )])

        self.assertEqual(direct[0].applied_version, '10.16.1.2')

    def test_selects_from_the_published_versions(self):
        resolver = FakeResolver(published={
            ('org.apache.derby', 'derby'): ['10.15.2.1', '10.16.1.2', '10.17.1.0'],
        })
        direct = self._resolved([_java_vuln(
            'org.apache.derby:derby', 'opt/spark/jars/derby-10.16.1.1.jar',
            '10.16.1.1', '10.16.1.2',
        )], resolver)

        finding = direct[0]
        self.assertEqual(finding.applied_version, '10.17.1.0')
        self.assertEqual(finding.highest_recommended, '10.16.1.2')
        self.assertEqual(finding.cap_label, '10.x')

    def test_unpublished_new_major_does_not_override_a_published_version(self):
        """The original failure: Trivy recommends jackson-databind 3.1.4, which does
        not exist under com.fasterxml.jackson.core."""
        resolver = FakeResolver(published={(JACKSON, 'jackson-databind'): ['2.21.4', '2.22.2']})
        direct = self._resolved(
            [self._databind('2.21.2', '2.18.8, 2.21.4, 3.1.4')], resolver,
        )

        finding = direct[0]
        self.assertEqual(finding.applied_version, '2.22.2')
        self.assertEqual(finding.highest_recommended, '3.1.4')
        self.assertEqual(finding.unpublished_majors, [3])
        self.assertEqual(len(finding.fixed_cves), 1)

    def test_cves_the_applied_version_does_not_address_are_residual(self):
        resolver = FakeResolver(published={(JACKSON, 'jackson-databind'): ['2.22.2']})
        direct = self._resolved([
            self._databind('2.21.2', '2.22.2', 'CVE-2025-0001'),
            self._databind('2.21.2', '3.1.4', 'CVE-2025-0002'),
            self._databind('2.21.2', '3.1.4', 'CVE-2025-0003'),
        ], resolver)

        finding = direct[0]
        self.assertEqual(finding.applied_version, '2.22.2')
        self.assertEqual([c['vulnerability_id'] for c in finding.fixed_cves], ['CVE-2025-0001'])
        self.assertEqual(
            [c['vulnerability_id'] for c in finding.residual_cves],
            ['CVE-2025-0002', 'CVE-2025-0003'],
        )

    def test_nothing_published_leaves_every_cve_residual(self):
        resolver = FakeResolver()
        direct = self._resolved([self._databind('2.21.2', '2.22.2')], resolver)

        finding = direct[0]
        self.assertEqual(finding.applied_version, '')
        self.assertFalse(finding.metadata_available)
        self.assertEqual(finding.metadata_error, '')
        self.assertEqual(len(finding.residual_cves), 1)
        self.assertEqual(finding.fixed_cves, [])

    def test_unreachable_maven_central_is_reported_not_hidden(self):
        resolver = FakeResolver(unreachable='URLError: unknown url type: https')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            direct = self._resolved([self._databind('2.21.2', '2.22.2')], resolver)

        finding = direct[0]
        self.assertEqual(finding.applied_version, '')
        self.assertFalse(finding.metadata_available)
        self.assertEqual(finding.metadata_error, 'URLError: unknown url type: https')
        self.assertIn(
            '-> no published version meets the recommendation '
            '(unable to read Maven metadata: URLError',
            out.getvalue(),
        )
        self.assertIn(
            'WARNING: Unable to query Maven Central for 1 direct dependency; no update '
            'was applied and they are listed in section 1.C',
            out.getvalue(),
        )
        self.assertNotIn('unpatched', out.getvalue())

    def test_a_version_without_a_jar_is_skipped(self):
        resolver = FakeResolver(
            published={(JACKSON, 'jackson-databind'): ['2.22.1', '2.22.2']},
            missing_jars={(JACKSON, 'jackson-databind', '2.22.2')},
        )
        direct = self._resolved([self._databind('2.21.2', '2.22.1')], resolver)

        self.assertEqual(direct[0].applied_version, '2.22.1')

    def test_a_version_that_addresses_no_cve_is_not_applied(self):
        resolver = FakeResolver(published={(JACKSON, 'jackson-databind'): ['2.21.5']})
        direct = self._resolved([self._databind('2.21.4', '2.21.8')], resolver)

        self.assertEqual(direct[0].applied_version, '')
        self.assertEqual(len(direct[0].residual_cves), 1)

    def test_each_installed_version_is_resolved_separately(self):
        resolver = FakeResolver(published={
            (JACKSON, 'jackson-databind'): ['2.18.6', '2.21.4', '2.22.2'],
        })
        direct = self._resolved([
            self._databind('2.21.2', '2.22.2', 'CVE-A'),
            self._databind('2.18.0', '2.18.6', 'CVE-B'),
        ], resolver)

        by_installed = {f.installed_version: f.applied_version for f in direct}
        self.assertEqual(by_installed, {'2.21.2': '2.22.2', '2.18.0': '2.22.2'})

    def test_osv_vulnerabilities_are_recorded_for_the_applied_version(self):
        resolver = FakeResolver(
            published={(JACKSON, 'jackson-databind'): ['2.22.2']},
            vulns={(JACKSON, 'jackson-databind', '2.22.2'): ['GHSA-a (CVE-1)']},
        )
        direct = self._resolved([self._databind('2.21.2', '2.22.2')], resolver)

        self.assertTrue(direct[0].osv_checked)
        self.assertEqual(direct[0].osv_vulns, ['GHSA-a (CVE-1)'])
        self.assertEqual(resolver.vuln_queries, [(JACKSON, 'jackson-databind', '2.22.2')])

    def test_osv_failure_is_recorded_and_does_not_block_patching(self):
        resolver = FakeResolver(
            published={(JACKSON, 'jackson-databind'): ['2.22.2']},
            vulns={(JACKSON, 'jackson-databind', '2.22.2'): None},
        )
        direct = self._resolved([self._databind('2.21.2', '2.22.2')], resolver)

        self.assertEqual(direct[0].applied_version, '2.22.2')
        self.assertTrue(direct[0].osv_checked)
        self.assertIsNone(direct[0].osv_vulns)

    def test_osv_is_not_queried_when_nothing_is_applied(self):
        resolver = FakeResolver(published={(JACKSON, 'jackson-databind'): ['2.21.2']})
        self._resolved([self._databind('2.21.2', '2.22.2')], resolver)

        self.assertEqual(resolver.vuln_queries, [])

    def test_alternative_is_reported_when_it_differs(self):
        resolver = FakeResolver(published={
            (JACKSON, 'jackson-databind'): ['2.21.8', '2.22.3'],
        })
        direct = self._resolved(
            [self._databind('2.21.4', '2.21.8')], resolver, show_alternative=True,
        )

        self.assertEqual(direct[0].applied_version, '2.22.3')
        self.assertEqual(direct[0].alternative_version, '2.21.8')
        self.assertEqual(direct[0].alternative_scope, 'minor')

    def test_alternative_uses_the_other_scope(self):
        resolver = FakeResolver(published={
            (JACKSON, 'jackson-databind'): ['2.21.8', '2.22.3'],
        })
        direct = self._resolved(
            [self._databind('2.21.4', '2.21.8')], resolver, scope='minor', show_alternative=True,
        )

        self.assertEqual(direct[0].applied_version, '2.21.8')
        self.assertEqual(direct[0].alternative_version, '2.22.3')
        self.assertEqual(direct[0].alternative_scope, 'major')

    def test_alternative_is_hidden_when_identical_or_not_requested(self):
        resolver = FakeResolver(published={(JACKSON, 'jackson-databind'): ['2.21.8']})
        same = self._resolved(
            [self._databind('2.21.4', '2.21.8')], resolver, show_alternative=True,
        )
        not_requested = self._resolved([self._databind('2.21.4', '2.21.8')], resolver)

        self.assertIsNone(same[0].alternative_version)
        self.assertIsNone(not_requested[0].alternative_version)

    def test_findings_without_a_fix_are_left_alone(self):
        direct = self._resolved([_java_vuln(
            'commons-lang:commons-lang', 'opt/spark/jars/commons-lang-2.6.jar', '2.6', '',
            status='affected',
        )], FakeResolver())

        self.assertEqual(direct[0].applied_version, '')
        self.assertEqual(direct[0].residual_cves, [])
        self.assertFalse(direct[0].published_checked)


class TestPublishedVersionsLookup(unittest.TestCase):
    """404 means 'not published'; any other failure means 'could not be checked'."""

    @staticmethod
    def _http_error(code):
        return urllib.error.HTTPError('http://x', code, 'msg', {}, None)

    def test_404_is_an_empty_list(self):
        with patch('urllib.request.urlopen', side_effect=self._http_error(404)):
            resolver = _mod.DirectVersionResolver()
            self.assertEqual(resolver.published_versions('g', 'a'), [])
            self.assertEqual(resolver.lookup_error('g', 'a'), '')

    def test_other_failures_are_none_with_the_reason(self):
        with patch('urllib.request.urlopen', side_effect=urllib.error.URLError('no route')):
            resolver = _mod.DirectVersionResolver()
            self.assertIsNone(resolver.published_versions('g', 'a'))
            self.assertIn('no route', resolver.lookup_error('g', 'a'))

    def test_http_500_is_none(self):
        with patch('urllib.request.urlopen', side_effect=self._http_error(500)):
            resolver = _mod.DirectVersionResolver()
            self.assertIsNone(resolver.published_versions('g', 'a'))



class TestUnresolvableNote(unittest.TestCase):

    @staticmethod
    def _finding(applied='', **kwargs):
        return _mod.DirectFinding(
            group='com.fasterxml.jackson.core', name='jackson-databind',
            installed_version='2.21.2', applied_version=applied,
            published_checked=True, **kwargs,
        )

    def test_unpublished_major_mentions_group(self):
        note = JarVulnerabilityParser._unresolvable_note(
            self._finding(applied='2.22.2', unpublished_majors=[3])
        )

        self.assertIn('No 3.x version is published under group com.fasterxml.jackson.core', note)
        self.assertIn('different group ID', note)
        self.assertIn('patched to 2.22.2', note)

    def test_not_patched_says_no_update_applied(self):
        note = JarVulnerabilityParser._unresolvable_note(self._finding())

        self.assertIn('No update was applied', note)
        self.assertNotIn('different group ID', note)

    def test_unreadable_metadata_is_reported(self):
        note = JarVulnerabilityParser._unresolvable_note(
            self._finding(metadata_available=False, metadata_error='URLError: boom')
        )

        self.assertIn('could not be read', note)
        self.assertIn('URLError: boom', note)

    def test_unpublished_artifact_is_not_blamed_on_the_network(self):
        note = JarVulnerabilityParser._unresolvable_note(
            self._finding(metadata_available=False)
        )

        self.assertIn('lists no versions', note)
        self.assertNotIn('could not be read', note)

    def test_offline_run_is_explained(self):
        finding = _mod.DirectFinding(
            group='g', name='a', installed_version='1.0.0', published_checked=False,
        )
        note = JarVulnerabilityParser._unresolvable_note(finding)

        self.assertIn('--resolve-direct was not used', note)


class TestResolveIndirect(unittest.TestCase):

    @staticmethod
    def _finding(jar='hadoop-client-runtime-3.5.0.jar'):
        cve = _mod._cve_from_vuln(_java_vuln(
            'com.fasterxml.jackson.core:jackson-core', f'opt/spark/jars/{jar}', '2.18.6', '2.21.4',
        ))
        return _mod.IndirectFinding(jar_filename=jar, cves=[cve])

    def test_without_resolve_indirect_is_unresolved(self):
        finding = self._finding()
        JarVulnerabilityParser._resolve_indirect([finding], False, 20)

        self.assertEqual(finding.disposition, 'unresolved')
        self.assertIn('--resolve-indirect', finding.resolution['resolution_note'])

    def test_skipped_findings_are_not_resolved(self):
        finding = self._finding()
        finding.skipped = True
        JarVulnerabilityParser._resolve_indirect([finding], True, 20)

        self.assertIsNone(finding.resolution)
        self.assertEqual(finding.disposition, 'skipped')

    def test_dispositions_from_resolution(self):
        def resolution(group, new_version):
            return _mod.OuterJarResolution(
                jar_filename='x.jar', group=group, artifact='x',
                installed_version='1.0.0', new_version=new_version,
                classifier='', resolution_note='note', vulns=[],
            )

        patched, at_latest, unresolved = self._finding(), self._finding(), self._finding()
        patched.resolution = resolution('g', '1.0.1')
        at_latest.resolution = resolution('g', '')
        unresolved.resolution = resolution('', '')

        self.assertEqual(patched.disposition, 'patched')
        self.assertEqual(at_latest.disposition, 'at_latest')
        self.assertEqual(unresolved.disposition, 'unresolved')


# ---------------------------------------------------------------------------
# OsVulnerabilityParser._classify
# ---------------------------------------------------------------------------

class TestOsClassify(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _make_parser(self, os_vulns):
        report = _make_report([], os_vulns)
        path = os.path.join(self.tmp, 'report.json')
        with open(path, 'w') as fh:
            json.dump(report, fh)
        parser = OsVulnerabilityParser(path)
        parser._load()
        return parser

    def test_fixed_os_pkg_is_patched(self):
        findings = self._make_parser([
            _os_vuln('libssl3', '3.3.0-r2', '3.3.1-r0')
        ])._classify()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].name, 'libssl3')
        self.assertEqual(findings[0].installed_version, '3.3.0-r2')
        self.assertEqual(findings[0].applied_version, '3.3.1-r0')
        self.assertEqual(len(findings[0].fixed_cves), 1)

    def test_not_fixed_os_pkg_is_unfixed(self):
        findings = self._make_parser([
            _os_vuln('busybox', '1.36.0-r0', '', status='affected')
        ])._classify()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].applied_version, '')
        self.assertEqual(findings[0].unfixed_cves[0]['pkg_name'], 'busybox')

    def test_multiple_cves_patch_to_highest_fixed_version(self):
        """Multiple CVEs for the same (name, installed) produce one finding at the highest fix."""
        findings = self._make_parser([
            _os_vuln('libssl3', '3.3.0-r2', '3.3.2-r0', vuln_id='CVE-A'),
            _os_vuln('libssl3', '3.3.0-r2', '3.3.1-r0', vuln_id='CVE-B'),
        ])._classify()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].applied_version, '3.3.2-r0')
        self.assertEqual(len(findings[0].fixed_cves), 2)

    def test_each_installed_version_gets_its_own_finding(self):
        findings = self._make_parser([
            _os_vuln('libssl3', '3.3.0-r2', '3.3.1-r0'),
            _os_vuln('libssl3', '3.2.0-r0', '3.2.1-r0'),
        ])._classify()

        self.assertEqual(len(findings), 2)

    def test_fixed_and_unfixed_cves_on_one_package(self):
        findings = self._make_parser([
            _os_vuln('libssl3', '3.3.0-r2', '3.3.1-r0', vuln_id='CVE-A'),
            _os_vuln('libssl3', '3.3.0-r2', '', status='affected', vuln_id='CVE-B'),
        ])._classify()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].applied_version, '3.3.1-r0')
        self.assertEqual(len(findings[0].unfixed_cves), 1)


# ---------------------------------------------------------------------------
# Full run() integration - synthetic Trivy report
# ---------------------------------------------------------------------------

class TestFullRun(unittest.TestCase):
    """End-to-end: write a synthetic Trivy report, run both parsers, verify outputs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _paths(self):
        return (
            os.path.join(self.tmp, 'report.json'),
            os.path.join(self.tmp, 'java-updates.json'),
            os.path.join(self.tmp, 'java-report.txt'),
            os.path.join(self.tmp, 'os-updates.json'),
            os.path.join(self.tmp, 'os-report.txt'),
        )

    def _run(
        self, report, resolve_direct=False, resolve_indirect=False, skip_prefixes=None,
        resolver=None, direct_scope='major', show_alternative=False,
    ):
        report_path, jar_json, jar_report, os_json, os_report = self._paths()
        with open(report_path, 'w') as fh:
            json.dump(report, fh)

        with patch.object(_mod, 'DirectVersionResolver', return_value=resolver):
            JarVulnerabilityParser(report_path).run(
                output_json_path=jar_json,
                report_path=jar_report,
                resolve_direct=resolve_direct or resolver is not None,
                resolve_indirect=resolve_indirect,
                skip_prefixes=skip_prefixes or [],
                resolver_timeout=20,
                direct_scope=direct_scope,
                show_alternative=show_alternative,
            )
        OsVulnerabilityParser(report_path).run(output_json_path=os_json, report_path=os_report)

        with open(jar_json) as fh:
            jar_updates = json.load(fh)
        with open(jar_report) as fh:
            jar_report_text = fh.read()
        with open(os_json) as fh:
            os_updates = json.load(fh)
        with open(os_report) as fh:
            os_report_text = fh.read()
        return jar_updates, jar_report_text, os_updates, os_report_text

    def test_run_produces_correct_output_files(self):
        report = _make_report(
            java_vulns=[
                # Direct + fixed -> patched, listed in 1.A
                _java_vuln(
                    'at.yawk.lz4:lz4-java',
                    'opt/spark/jars/lz4-java-1.11.0.jar',
                    '1.11.0', '1.11.1', vuln_id='CVE-LZ4',
                ),
                # Indirect -> not resolved, listed in 2.D
                _java_vuln(
                    'com.fasterxml.jackson.core:jackson-core',
                    'opt/spark/jars/hadoop-client-runtime-3.5.0.jar',
                    '2.18.6', '2.21.4', vuln_id='CVE-JACKSON',
                ),
                # Direct + not fixed -> listed in 1.C
                _java_vuln(
                    'commons-lang:commons-lang',
                    'opt/spark/jars/commons-lang-2.6.jar',
                    '2.6', '',
                    status='affected', vuln_id='CVE-LANG',
                ),
            ],
            os_vulns=[
                _os_vuln('libssl3', '3.3.0-r2', '3.3.1-r0', vuln_id='CVE-SSL'),
                _os_vuln('musl', '1.2.4-r2', '', status='affected', vuln_id='CVE-MUSL'),
            ],
        )

        jar_updates, jar_text, os_updates, os_text = self._run(report)

        # --- Java output JSON ---
        self.assertEqual(len(jar_updates), 1)
        self.assertEqual(jar_updates[0]['name'], 'lz4-java')
        self.assertEqual(jar_updates[0]['versions']['new'], '1.11.1')

        # --- Java report ---
        self.assertIn('1. DIRECT DEPENDENCIES', jar_text)
        self.assertIn('2. INDIRECT DEPENDENCIES', jar_text)
        self.assertIn('A. Patched', jar_text)
        self.assertIn('Update      : 1.11.0 -> 1.11.1', jar_text)
        self.assertIn('CVE-LZ4', jar_text)
        self.assertIn('B. No fix available', jar_text)
        self.assertIn('commons-lang:commons-lang', jar_text)
        self.assertIn('CVE-LANG', jar_text)
        self.assertIn('D. Resolution failed', jar_text)
        self.assertIn('hadoop-client-runtime-3.5.0.jar', jar_text)
        self.assertIn('CVE-JACKSON', jar_text)

        # --- OS output JSON ---
        self.assertEqual(len(os_updates), 1)
        self.assertEqual(os_updates[0]['name'], 'libssl3')
        self.assertNotIn('group', os_updates[0])

        # --- OS report ---
        self.assertIn('1. OS PACKAGES', os_text)
        self.assertIn('A. Patched', os_text)
        self.assertIn('Update  : 3.3.0-r2 -> 3.3.1-r0', os_text)
        self.assertIn('CVE-SSL', os_text)
        self.assertIn('B. No fix available', os_text)
        self.assertIn('musl', os_text)
        self.assertIn('CVE-MUSL', os_text)

    def test_report_shows_substitution_and_unaddressed_cves(self):
        report = _make_report(java_vulns=[
            _java_vuln(
                'org.apache.derby:derby', 'opt/spark/jars/derby-10.16.1.1.jar',
                '10.16.1.1', '10.16.1.2', vuln_id='CVE-DERBY',
            ),
            _java_vuln(
                'com.fasterxml.jackson.core:jackson-databind',
                'opt/spark/jars/jackson-databind-2.21.2.jar',
                '2.21.2', '3.1.4', vuln_id='CVE-JACKSON',
            ),
        ])
        resolver = FakeResolver(
            published={
                ('org.apache.derby', 'derby'): ['10.16.1.1', '10.16.1.2', '10.17.1.0'],
                (JACKSON, 'jackson-databind'): ['2.21.2'],
            },
            vulns={('org.apache.derby', 'derby', '10.17.1.0'): ['GHSA-d (CVE-9)']},
        )

        jar_updates, jar_text, _, _ = self._run(report, resolver=resolver)

        self.assertEqual(
            [(u['name'], u['versions']['new']) for u in jar_updates],
            [('derby', '10.17.1.0')],
        )
        self.assertIn('Update      : 10.16.1.1 -> 10.17.1.0', jar_text)
        self.assertIn('Substituted : 10.16.1.2 (Trivy recommended)', jar_text)
        self.assertIn(
            'Reason      : Newer version available; 10.17.1.0 is the highest stable 10.x '
            'on Maven Central',
            jar_text,
        )
        self.assertIn(
            'Known vulnerabilities in 10.17.1.0 (OSV.dev): 1 - GHSA-d (CVE-9)', jar_text
        )
        self.assertIn('C. No published version meets the recommendation', jar_text)
        self.assertIn('Recommended : 3.1.4', jar_text)
        self.assertIn('Patched to  : (none)', jar_text)
        self.assertIn('No 3.x version is published under group', jar_text)
        self.assertIn('CVE-JACKSON', jar_text)

    def test_report_omits_substitution_when_the_recommendation_is_applied(self):
        report = _make_report(java_vulns=[_java_vuln(
            'at.yawk.lz4:lz4-java', 'opt/spark/jars/lz4-java-1.11.0.jar', '1.11.0', '1.11.1',
        )])
        resolver = FakeResolver(published={('at.yawk.lz4', 'lz4-java'): ['1.11.1']})

        _, jar_text, _, _ = self._run(report, resolver=resolver)

        self.assertIn('Update      : 1.11.0 -> 1.11.1', jar_text)
        self.assertNotIn('Substituted', jar_text)
        self.assertNotIn('Reason', jar_text)
        self.assertIn('Known vulnerabilities in 1.11.1 (OSV.dev): none', jar_text)

    def test_report_shows_osv_failure_and_caps_the_list(self):
        report = _make_report(java_vulns=[
            _java_vuln('at.yawk.lz4:lz4-java', 'opt/a/lz4-java-1.11.0.jar', '1.11.0', '1.11.1'),
            _java_vuln('org.apache.derby:derby', 'opt/b/derby-10.16.1.1.jar', '10.16.1.1', '10.16.1.2'),
        ])
        resolver = FakeResolver(
            published={
                ('at.yawk.lz4', 'lz4-java'): ['1.11.1'],
                ('org.apache.derby', 'derby'): ['10.16.1.2'],
            },
            vulns={
                ('at.yawk.lz4', 'lz4-java', '1.11.1'): None,
                ('org.apache.derby', 'derby', '10.16.1.2'): [f'GHSA-{n}' for n in range(12)],
            },
        )

        _, jar_text, _, _ = self._run(report, resolver=resolver)

        self.assertIn('Known vulnerabilities in 1.11.1 (OSV.dev): query failed', jar_text)
        self.assertIn('Known vulnerabilities in 10.16.1.2 (OSV.dev): 12 - GHSA-0', jar_text)
        self.assertIn('GHSA-9, ... and 2 more', jar_text)
        self.assertNotIn('GHSA-10', jar_text)

    def test_report_warns_when_the_recommendation_cannot_be_used(self):
        report = _make_report(java_vulns=[_java_vuln(
            DATABIND, 'opt/spark/jars/jackson-databind-2.21.4.jar', '2.21.4', '2.21.8, 3.0.7',
        )])
        resolver = FakeResolver(
            published={(JACKSON, 'jackson-databind'): ['2.22.6', '3.0.5']},
        )

        _, jar_text, _, _ = self._run(report, resolver=resolver)

        self.assertIn('Update      : 2.21.4 -> 2.22.6', jar_text)
        self.assertIn('Substituted : 3.0.7 (Trivy recommended)', jar_text)
        self.assertIn('Unable to use recommended 3.0.7 within the version rules', jar_text)

    def test_report_shows_the_alternative_only_when_requested(self):
        report = _make_report(java_vulns=[_java_vuln(
            DATABIND, 'opt/spark/jars/jackson-databind-2.21.4.jar', '2.21.4', '2.21.8',
        )])
        resolver = FakeResolver(
            published={(JACKSON, 'jackson-databind'): ['2.21.8', '2.22.3']},
        )

        _, shown, _, _ = self._run(report, resolver=resolver, show_alternative=True)
        _, hidden, _, _ = self._run(report, resolver=resolver)

        self.assertIn('Update      : 2.21.4 -> 2.22.3', shown)
        self.assertIn('Alternative : 2.21.8 (--direct-scope minor)', shown)
        self.assertNotIn('Alternative', hidden)

    def test_minor_scope_changes_the_patch(self):
        report = _make_report(java_vulns=[_java_vuln(
            DATABIND, 'opt/spark/jars/jackson-databind-2.21.4.jar', '2.21.4', '2.21.8',
        )])
        resolver = FakeResolver(
            published={(JACKSON, 'jackson-databind'): ['2.21.8', '2.22.3']},
        )

        jar_updates, _, _, _ = self._run(report, resolver=resolver, direct_scope='minor')

        self.assertEqual(jar_updates[0]['versions']['new'], '2.21.8')

    def test_report_lists_each_installed_version(self):
        report = _make_report(java_vulns=[
            _java_vuln(
                'at.yawk.lz4:lz4-java', 'opt/a/lz4-java-1.11.0.jar',
                '1.11.0', '1.11.1', vuln_id='CVE-A',
            ),
            _java_vuln(
                'at.yawk.lz4:lz4-java', 'opt/b/lz4-java-1.10.0.jar',
                '1.10.0', '1.10.1', vuln_id='CVE-B',
            ),
        ])

        jar_updates, jar_text, _, _ = self._run(report)

        self.assertEqual(len(jar_updates), 2)
        self.assertIn('Update      : 1.11.0 -> 1.11.1', jar_text)
        self.assertIn('Update      : 1.10.0 -> 1.10.1', jar_text)

    def test_indirect_patched_cves_are_marked_unverified(self):
        report = _make_report(java_vulns=[
            _java_vuln(
                'com.fasterxml.jackson.core:jackson-core',
                'opt/spark/jars/hadoop-client-runtime-3.5.0.jar',
                '2.18.6', '2.21.4', vuln_id='CVE-JACKSON',
            ),
        ])
        resolution = _mod.OuterJarResolution(
            jar_filename='hadoop-client-runtime-3.5.0.jar',
            group='org.apache.hadoop', artifact='hadoop-client-runtime',
            installed_version='3.5.0', new_version='3.5.1', classifier='',
            resolution_note='Resolved. Upgrade 3.5.0 -> 3.5.1.', vulns=[],
        )

        with patch.object(_mod.MavenOuterJarResolver, 'resolve', return_value=resolution):
            jar_updates, jar_text, _, _ = self._run(report, resolve_indirect=True)

        self.assertEqual(
            jar_updates,
            [{
                'name': 'hadoop-client-runtime',
                'group': 'org.apache.hadoop',
                'versions': {'old': '3.5.0', 'new': '3.5.1'},
            }],
        )
        self.assertIn('A. Patched (CVEs expected to be addressed, unverified)', jar_text)
        self.assertIn('expected to be addressed, unverified', jar_text)
        self.assertIn('Bundled library: com.fasterxml.jackson.core:jackson-core@2.18.6', jar_text)
        self.assertIn('CVE-JACKSON', jar_text)

    def test_cve_in_several_jar_paths_is_listed_once_when_patched(self):
        report = _make_report(java_vulns=[
            _java_vuln(
                'io.netty:netty-transport-native-epoll',
                f'opt/spark/jars/netty-transport-native-epoll-4.2.13.Final-{arch}.jar',
                '4.2.13.Final', '4.2.15.Final', vuln_id='CVE-EPOLL',
            )
            for arch in ('linux-aarch_64', 'linux-x86_64')
        ])

        _, jar_text, _, _ = self._run(report)

        self.assertEqual(jar_text.count('- CVE-EPOLL'), 1)
        self.assertIn('CVEs addressed (1):', jar_text)
        self.assertIn('netty-transport-native-epoll-4.2.13.Final-linux-aarch_64.jar', jar_text)
        self.assertIn('netty-transport-native-epoll-4.2.13.Final-linux-x86_64.jar', jar_text)

    def test_patch_to_different_major_version_is_flagged(self):
        report = _make_report(java_vulns=[
            _java_vuln(
                'org.apache.hive:hive-exec', 'opt/spark/jars/hive-exec-2.3.10-core.jar',
                '2.3.10', '4.0.1', vuln_id='CVE-HIVE',
            ),
        ])

        _, jar_text, _, _ = self._run(report)

        self.assertIn('Update      : 2.3.10 -> 4.0.1', jar_text)
        self.assertIn('different major version series', jar_text)

    def test_report_headings_and_summary_labels(self):
        report = _make_report(java_vulns=[_java_vuln(
            'io.netty:netty-handler', 'opt/spark/jars/netty-all-4.2.7.Final.jar',
            '4.2.7.Final', '4.2.15.Final',
        )])

        _, jar_text, _, _ = self._run(report)

        for heading in (
            'A. Patched\n',
            'B. No fix available\n',
            'C. No published version meets the recommendation\n',
            'A. Patched (CVEs expected to be addressed, unverified)\n',
            'B. Outer JAR already at the latest version in its series\n',
            'C. Skipped (--skip-prefixes match)\n',
            'D. Resolution failed\n',
        ):
            self.assertIn(heading, jar_text)
        for label in (
            '1.A  Direct: Patched ',
            '1.B  Direct: No fix available ',
            '1.C  Direct: No version meets recommendation ',
            '2.A  Indirect: Patched (CVEs unverified) ',
            '2.B  Indirect: Outer JAR at latest in series ',
            '2.C  Indirect: Skipped (--skip-prefixes) ',
            '2.D  Indirect: Resolution failed ',
        ):
            self.assertIn(label, jar_text)
        self.assertNotIn('Not patched', jar_text)
        self.assertNotIn('unpatched', jar_text)

    def test_skipped_indirect_listed_in_section_c(self):
        report = _make_report(java_vulns=[
            _java_vuln(
                'io.netty:netty-handler',
                'opt/cassandra-data-migrator/cassandra-data-migrator-6.0.1.jar',
                '4.2.7.Final', '4.2.15.Final', vuln_id='CVE-NETTY',
            ),
        ])

        _, jar_text, _, _ = self._run(report, skip_prefixes=['cassandra-data-migrator'])

        self.assertIn('C. Skipped (--skip-prefixes match)', jar_text)
        self.assertIn('cassandra-data-migrator-6.0.1.jar', jar_text)
        self.assertIn('CVE-NETTY', jar_text)


# ---------------------------------------------------------------------------
# MavenOuterJarResolver._same_major_latest
# ---------------------------------------------------------------------------

class TestSameMajorLatest(unittest.TestCase):

    @staticmethod
    def _latest(installed, versions):
        return _mod.MavenOuterJarResolver._same_major_latest(installed, versions)

    def test_picks_the_highest_in_the_same_major(self):
        self.assertEqual(
            self._latest('3.29.0', ['3.28.0', '3.29.0', '3.30.1', '4.0.0']), '3.30.1'
        )

    def test_prereleases_are_never_selected(self):
        self.assertEqual(
            self._latest('3.29.0', ['3.29.0', '3.30.0', '3.31.0-rc1', '3.31.0.M1']), '3.30.0'
        )

    def test_only_prereleases_newer_means_no_upgrade(self):
        self.assertIsNone(self._latest('3.29.0', ['3.29.0', '3.30.0-beta.1']))

    def test_flavour_is_preserved(self):
        self.assertEqual(
            self._latest('33.6.0-jre', ['33.7.0-android', '33.7.0-jre']), '33.7.0-jre'
        )

    def test_no_newer_version(self):
        self.assertIsNone(self._latest('3.29.0', ['3.28.0', '3.29.0']))


# ---------------------------------------------------------------------------
# Command line options
# ---------------------------------------------------------------------------

class TestCommandLine(unittest.TestCase):

    POSITIONAL = ['report.json', 'jar.json', 'jar.txt', 'os.json', 'os.txt']

    def _parse(self, *options):
        argv = ['parse-vulnerabilities.py', *self.POSITIONAL, *options]
        with patch.object(sys, 'argv', argv):
            return _mod.ParseVulnerabilities._parse_args()

    def _rejected(self, *options):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
            self._parse(*options)
        self.assertEqual(raised.exception.code, 2)
        return stderr.getvalue()

    def test_defaults(self):
        args = self._parse()

        self.assertFalse(args.resolve_direct)
        self.assertFalse(args.show_alternative)
        self.assertEqual(args.direct_scope, 'major')

    def test_direct_scope_requires_resolve_direct(self):
        self.assertIn('--direct-scope requires --resolve-direct', self._rejected('--direct-scope', 'minor'))

    def test_show_alternative_requires_resolve_direct(self):
        self.assertIn('--show-alternative requires --resolve-direct', self._rejected('--show-alternative'))

    def test_invalid_scope_is_rejected(self):
        self.assertIn('invalid choice', self._rejected('--resolve-direct', '--direct-scope', 'patch'))

    def test_options_accepted_with_resolve_direct(self):
        args = self._parse('--resolve-direct', '--direct-scope', 'minor', '--show-alternative')

        self.assertTrue(args.resolve_direct)
        self.assertTrue(args.show_alternative)
        self.assertEqual(args.direct_scope, 'minor')

    def test_resolve_direct_alone_defaults_to_major_scope(self):
        self.assertEqual(self._parse('--resolve-direct').direct_scope, 'major')


if __name__ == '__main__':
    unittest.main()
