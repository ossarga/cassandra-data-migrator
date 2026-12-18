#!/usr/bin/env python3
"""
parse-vulnerabilities.py

Reads a Trivy vulnerability JSON report and produces update JSON files and
plain-text remediation reports for two vulnerability classes:

Java (lang-pkgs / Target: "Java")
----------------------------------
  Output JSON: same schema as spark-update-dependencies.json.
    { "name": str, "group": str, "versions": { "old": str, "new": str } }

  Report layout (one finding per artifact and installed version):

    1. Direct - the vulnerable library has its own JAR in the image
       A. Patched
       B. No fix available
       C. No published version meets the recommendation

    2. Indirect - the vulnerable library is shaded inside an outer JAR
       A. Patched (CVEs expected to be addressed, unverified)
       B. Outer JAR already at the latest version in its series
       C. Skipped (--skip-prefixes match)
       D. Resolution failed

  Every entry lists the CVEs it covers.  A direct artifact can appear in more
  than one section when only some of its CVEs could be patched.

OS packages (os-pkgs / Target: alpine/debian/etc.)
----------------------------------------------------
  Output JSON: same schema as the Java output but with no "group" key.
    { "name": str, "versions": { "old": str, "new": str } }

  Report layout (one finding per package and installed version):

    1. OS Packages
       A. Patched
       B. No fix available

Direct version selection (Java only)
------------------------------------
Trivy may report several fixed versions for one CVE, one per release series
(e.g. '2.18.8, 2.21.4, 3.1.4').  For each artifact and installed version the
script collects the fixed versions of all its CVEs and selects one version to
patch to, as follows (see _select_direct_version):

  1. Recommendations that are pre-releases (alpha, beta, rc, cr, milestone,
     snapshot, dev, ea, preview, pre) or not newer than the installed version
     are ignored.  The highest remaining one is the target.
  2. The cap is the target's major series when the target is in the installed
     major version; otherwise it is the target's major.minor series.  With
     --direct-scope minor the cap is always the target's major.minor series.
  3. Candidates are the stable, published versions newer than the installed one
     that keep the installed version's flavour (a 'jre' build is never replaced
     by an 'android' build), are in the installed major or a recommended major,
     and are within the cap.
  4. A candidate in a different major must itself meet a recommendation of that
     major; otherwise moving to a new major would not fix anything.
  5. The highest candidate is used.  If there is none, nothing is patched.

A CVE counts as addressed only when the selected version meets a fixed version
listed for that CVE in the same major series.  The remaining CVEs are listed in
section 1.C.

Without --resolve-direct the published versions are not looked up, so the only
candidates are the versions Trivy recommends.

Direct version resolution (Java only)
--------------------------------------
When --resolve-direct is passed, the candidates are the versions listed in
maven-metadata.xml for the artifact, and the selected JAR is checked to exist
on Maven Central so the later download cannot fail.  The known vulnerabilities
of the selected version are looked up on OSV.dev (api.osv.dev, no
authentication) and shown in the report.  This is informational: it never
changes the selection, and at most 10 are listed per entry.

--direct-scope {major,minor} chooses the cap in step 2 ('major' by default) and
--show-alternative also reports the version the other scope would select.
Both require --resolve-direct.

Indirect dependency resolution (Java only)
------------------------------------------
When --resolve-indirect is passed, the script attempts to automatically resolve
the outer JAR to a newer version on Maven Central using the following two-step
approach:

  Step 1 - Group resolution via Maven Search API
    Query https://search.maven.org/solrsearch/select?q=a:<artifact> to find
    the Maven group ID for the outer JAR.  The correct candidate is identified
    by confirming that the installed version exists in that group's version list
    on Maven Central (step 2 below).  This guards against selecting a fork or
    an unrelated artifact that happens to share the same name.

  Step 2 - Version list via Maven Central metadata
    Fetch https://repo1.maven.org/maven2/<group>/<artifact>/maven-metadata.xml
    and parse all available versions.  The latest stable version within the same
    major version series as the installed version is selected as the upgrade
    target.
    Staying within the same major avoids breaking API changes (e.g. jline 3.x
    would not be upgraded to 4.x automatically).

  Upgrading an outer JAR does not prove the bundled library was fixed, so the
  CVEs of a patched outer JAR are reported as "expected to be addressed,
  unverified".

  Outer JARs whose filename prefix matches any entry in --skip-prefixes are
  excluded from resolution and written to the report instead.  Use this for
  self-built JARs (e.g. cassandra-data-migrator) and project-level JARs
  (e.g. spark-) where the correct remediation is a source-level dependency
  bump and rebuild rather than a drop-in JAR replacement.

  If resolution fails for any reason (network error, ambiguous search
  results), the outer JAR is written to the report with the failure reason
  noted.
"""

import argparse
import json
import os
import re
import sys
import typing
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

class JarUpdateEntry(typing.TypedDict):
    """A single entry in the Java dependency-update output JSON.

    Mirrors the spark-update-dependencies.json schema:
      { "name": str, "group": str, "versions": { "old": str, "new": str } }
    """
    name: str
    group: str
    versions: dict  # {"old": str, "new": str}


class OsUpdateEntry(typing.TypedDict):
    """A single entry in the OS package update output JSON.

      { "name": str, "versions": { "old": str, "new": str } }
    """
    name: str
    versions: dict  # {"old": str, "new": str}


class CveRef(typing.TypedDict):
    """One vulnerability reported by Trivy for a package.

    Used for both Java and OS packages; pkg_path is empty for OS packages and
    target_version is empty when no fixed version applies.
    """
    vulnerability_id: str
    pkg_name: str
    pkg_path: str
    installed_version: str
    fixed_version: str    # raw Trivy FixedVersion field
    target_version: str   # version chosen from fixed_version for this installed version
    status: str
    severity: str
    title: str
    primary_url: str


class OuterJarResolution(typing.TypedDict):
    jar_filename: str
    group: str
    artifact: str
    installed_version: str
    new_version: str           # empty string when no newer version is available
    classifier: str            # e.g. 'jdk8', empty string if none
    resolution_note: str       # human-readable outcome summary
    vulns: list                # list[CveRef]


@dataclass
class DirectFinding:
    """All vulnerabilities for one directly-installed artifact at one installed version."""
    group: str
    name: str
    installed_version: str
    jar_filenames: list = field(default_factory=list)
    # CVEs Trivy has a fixed version for; filled by _classify
    fixable_cves: list = field(default_factory=list)
    # CVEs with no fixed version available yet; filled by _classify
    unfixed_cves: list = field(default_factory=list)

    # The fields below are filled by _resolve_direct.
    # fixable_cves covered by applied_version
    fixed_cves: list = field(default_factory=list)
    # fixable_cves that applied_version does not cover (all of them when nothing is applied)
    residual_cves: list = field(default_factory=list)
    # Version the JAR is patched to; empty when nothing could be patched
    applied_version: str = ''
    # Highest stable version Trivy recommends that is newer than the installed one
    highest_recommended: str = ''
    # Series the applied version was capped to, e.g. '2.x' or '2.21.x'
    cap_label: str = ''
    # True when the published versions were looked up on Maven Central
    published_checked: bool = False
    # False when maven-metadata.xml listed no versions or could not be read
    metadata_available: bool = True
    # Why maven-metadata.xml could not be read (network, TLS, HTTP 5xx...); empty
    # when it was read, or when the artifact simply is not published (HTTP 404)
    metadata_error: str = ''
    # Recommended major series with no published version under this group
    unpublished_majors: list = field(default_factory=list)
    # Known vulnerabilities of applied_version on OSV.dev; None when the query failed
    osv_checked: bool = False
    osv_vulns: list | None = None
    # Version the other --direct-scope would select; None when not requested or the same
    alternative_version: str | None = None
    alternative_scope: str = ''

    @property
    def pkg_name(self) -> str:
        return f'{self.group}:{self.name}' if self.group else self.name


INDIRECT_PATCHED = 'patched'
INDIRECT_AT_LATEST = 'at_latest'
INDIRECT_SKIPPED = 'skipped'
INDIRECT_UNRESOLVED = 'unresolved'


@dataclass
class IndirectFinding:
    """All vulnerabilities bundled inside one outer (shading) JAR."""
    jar_filename: str
    cves: list = field(default_factory=list)
    skipped: bool = False
    resolution: OuterJarResolution | None = None

    @property
    def disposition(self) -> str:
        if self.skipped:
            return INDIRECT_SKIPPED
        if self.resolution is not None:
            if self.resolution['new_version']:
                return INDIRECT_PATCHED
            if self.resolution['group']:
                return INDIRECT_AT_LATEST
        return INDIRECT_UNRESOLVED


@dataclass
class OsFinding:
    """All vulnerabilities for one OS package at one installed version."""
    name: str
    installed_version: str
    fixed_cves: list = field(default_factory=list)
    unfixed_cves: list = field(default_factory=list)
    applied_version: str = ''


# ---------------------------------------------------------------------------
# Maven resolver
# ---------------------------------------------------------------------------

# Matches the version portion of a JAR filename.
# Handles: name-1.2.3.jar, name-1.2.3-jdk8.jar, name_2.13-1.2.3.jar
_JAR_VERSION_RE = re.compile(
    r'-(\d+\.\d[\d.]*)(?:-([a-zA-Z][a-zA-Z0-9]*))?\.jar$'
)
_SCALA_SUFFIX_RE = re.compile(r'_\d+\.\d+$')
_XML_VERSION_RE = re.compile(r'<version>([^<]+)</version>')


def _version_key(version: str) -> list:
    """Return a sortable key for a version string.

    Numeric segments sort numerically; non-numeric segments sort
    lexicographically and after numeric segments of the same position.
    """
    def coerce(part: str):
        try:
            return (0, int(part))
        except ValueError:
            return (1, part)

    return [coerce(p) for p in re.split(r'[.\-]', version)]


class MavenOuterJarResolver:
    """Resolves an outer (shading) JAR to a newer version on Maven Central."""

    _SEARCH_URL = 'https://search.maven.org/solrsearch/select'
    _METADATA_URL = 'https://repo1.maven.org/maven2/{group_path}/{artifact}/maven-metadata.xml'

    def __init__(self, timeout: int = 20) -> None:
        self._timeout = timeout

    # ------------------------------------------------------------------
    # Filename parsing
    # ------------------------------------------------------------------

    @staticmethod
    def parse_jar_filename(jar_filename: str) -> tuple[str, str, str] | None:
        """Return (artifact_id, version, classifier) or None if unparseable.

        The classifier (e.g. 'jdk8') is extracted when present.
        Scala suffixes (e.g. '_2.13') are stripped from the artifact name.
        """
        m = _JAR_VERSION_RE.search(jar_filename)
        if not m:
            return None
        version = m.group(1)
        classifier = m.group(2) or ''
        stem = jar_filename[:m.start()]
        artifact = _SCALA_SUFFIX_RE.sub('', stem)
        return artifact, version, classifier

    # ------------------------------------------------------------------
    # Network helpers
    # ------------------------------------------------------------------

    def _search_by_artifact(self, artifact: str) -> list[dict]:
        """Query Maven Search API and return the list of matching documents."""
        url = (
            f'{self._SEARCH_URL}'
            f'?q=a:{urllib.parse.quote(artifact)}&rows=10&wt=json'
        )
        with urllib.request.urlopen(url, timeout=self._timeout) as resp:
            data = json.loads(resp.read())
        return data.get('response', {}).get('docs', [])

    def _get_versions(self, group: str, artifact: str) -> list[str]:
        """Fetch all versions of group:artifact from Maven Central metadata."""
        group_path = group.replace('.', '/')
        url = self._METADATA_URL.format(group_path=group_path, artifact=artifact)
        with urllib.request.urlopen(url, timeout=self._timeout) as resp:
            content = resp.read().decode()
        return list(dict.fromkeys(_XML_VERSION_RE.findall(content)))

    # ------------------------------------------------------------------
    # Version selection
    # ------------------------------------------------------------------

    @staticmethod
    def _same_major_latest(installed: str, all_versions: list[str]) -> str | None:
        """Return the latest stable version in the same major series as *installed*.

        Staying within the same major avoids silent breaking API changes, and
        pre-releases are never selected.  The flavour of the installed version
        is preserved, as for direct dependencies.  Returns None if no newer
        stable same-major version exists.
        """
        installed_parsed = _parse_version(installed)

        candidates = []
        for version in all_versions:
            parsed = _parse_version(version)
            if (
                parsed.numbers
                and not parsed.prerelease
                and parsed.flavour == installed_parsed.flavour
                and parsed.major == installed_parsed.major
                and parsed.value > installed_parsed.value
            ):
                candidates.append(version)
        if not candidates:
            return None
        return max(candidates, key=lambda v: (_parse_version(v).value, _version_key(v)))

    # ------------------------------------------------------------------
    # Public resolution entry point
    # ------------------------------------------------------------------

    def resolve(self, jar_filename: str, vulns: list) -> OuterJarResolution:
        """Attempt to resolve *jar_filename* to a newer Maven Central version.

        Returns an OuterJarResolution whose new_version is an empty string
        when no upgrade is available or resolution fails.
        """
        parsed = self.parse_jar_filename(jar_filename)
        if parsed is None:
            return OuterJarResolution(
                jar_filename=jar_filename,
                group='', artifact='', installed_version='', new_version='',
                classifier='',
                resolution_note='Could not parse version from filename.',
                vulns=vulns,
            )

        artifact, version, classifier = parsed

        # Step 1 — find the Maven group
        try:
            candidates = self._search_by_artifact(artifact)
        except Exception as exc:
            return OuterJarResolution(
                jar_filename=jar_filename,
                group='', artifact=artifact, installed_version=version,
                new_version='', classifier=classifier,
                resolution_note=f'Maven Search API error: {exc}',
                vulns=vulns,
            )

        if not candidates:
            return OuterJarResolution(
                jar_filename=jar_filename,
                group='', artifact=artifact, installed_version=version,
                new_version='', classifier=classifier,
                resolution_note='No results from Maven Search API.',
                vulns=vulns,
            )

        # Step 2 — confirm group by checking the installed version is in its
        # version list, then pick the latest same-major upgrade
        for candidate in candidates:
            group = candidate.get('g', '')
            try:
                all_versions = self._get_versions(group, artifact)
            except Exception:
                continue

            if version not in all_versions:
                continue  # not the right group for this JAR

            new_version = self._same_major_latest(version, all_versions)

            if new_version is None:
                note = (
                    f'Resolved to {group}:{artifact}. '
                    f'No newer version in the {version.split(".")[0]}.x series '
                    f'(latest on Central: {all_versions[-1]}).'
                )
            else:
                note = f'Resolved to {group}:{artifact}. Upgrade {version} -> {new_version}.'

            return OuterJarResolution(
                jar_filename=jar_filename,
                group=group, artifact=artifact,
                installed_version=version,
                new_version=new_version or '',
                classifier=classifier,
                resolution_note=note,
                vulns=vulns,
            )

        # No candidate's version list contained the installed version
        groups_tried = [c.get('g', '') for c in candidates]
        return OuterJarResolution(
            jar_filename=jar_filename,
            group='', artifact=artifact, installed_version=version,
            new_version='', classifier=classifier,
            resolution_note=(
                f'Could not confirm group for {artifact}@{version}. '
                f'Candidates tried: {groups_tried}.'
            ),
            vulns=vulns,
        )


# ---------------------------------------------------------------------------
# Direct version availability checker and OSV.dev client
# ---------------------------------------------------------------------------

class OsvClient:
    """Queries the OSV.dev public API for known vulnerabilities.

    OSV.dev is free, requires no authentication, and uses the same underlying
    vulnerability data that Trivy uses.  A query for a specific (package,
    version) pair returns the list of vulnerabilities affecting that version.
    An empty list means the version is clean.
    """

    _QUERY_URL = 'https://api.osv.dev/v1/query'

    def __init__(self, timeout: int = 20) -> None:
        self._timeout = timeout

    def known_vulns(self, group: str, artifact: str, version: str) -> list[str] | None:
        """Return the known vulnerabilities for group:artifact@version.

        Each entry is the OSV ID followed by its CVE aliases, e.g.
        'GHSA-xxxx (CVE-2025-0001)'.  Returns None if the query fails, so
        callers can distinguish a failed query from a clean version ([]).
        """
        payload = json.dumps({
            'package': {
                'name': f'{group}:{artifact}',
                'ecosystem': 'Maven',
            },
            'version': version,
        }).encode()
        req = urllib.request.Request(
            self._QUERY_URL,
            data=payload,
            headers={'Content-Type': 'application/json'},
            method='POST',
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                data = json.loads(resp.read())
        except Exception:
            return None

        found: list[str] = []
        for vuln in data.get('vulns', []):
            cves = [a for a in vuln.get('aliases', []) if a.startswith('CVE-')]
            vuln_id = vuln.get('id', '')
            found.append(f'{vuln_id} ({", ".join(cves)})' if cves else vuln_id)
        return found


class MavenJarAvailabilityChecker:
    """Checks whether a specific JAR version exists on Maven Central and
    enumerates all published versions from maven-metadata.xml."""

    _JAR_URL = (
        'https://repo1.maven.org/maven2/'
        '{group_path}/{artifact}/{version}/{artifact}-{version}.jar'
    )
    _METADATA_URL = (
        'https://repo1.maven.org/maven2/'
        '{group_path}/{artifact}/maven-metadata.xml'
    )

    def __init__(self, timeout: int = 20) -> None:
        self._timeout = timeout

    def exists(self, group: str, artifact: str, version: str) -> bool:
        """Return True if the JAR for group:artifact:version is on Maven Central."""
        group_path = group.replace('.', '/')
        url = self._JAR_URL.format(
            group_path=group_path, artifact=artifact, version=version
        )
        req = urllib.request.Request(url, method='HEAD')
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                return resp.status == 200
        except urllib.error.HTTPError as e:
            return e.code != 404
        except Exception:
            return False

    def published_versions(self, group: str, artifact: str) -> list[str]:
        """Return all versions listed in maven-metadata.xml, in the order they
        appear (oldest to newest as Maven publishes them).

        Returns [] when the artifact is not published under this group (HTTP 404).
        Any other failure (network, TLS, HTTP 5xx) raises, so callers can tell
        'not published' apart from 'could not be checked'.
        """
        group_path = group.replace('.', '/')
        url = self._METADATA_URL.format(group_path=group_path, artifact=artifact)
        try:
            with urllib.request.urlopen(url, timeout=self._timeout) as resp:
                content = resp.read().decode()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return []
            raise
        return list(dict.fromkeys(_XML_VERSION_RE.findall(content)))


class DirectVersionResolver:
    """Network lookups needed to select a direct dependency's target version.

    Every lookup is cached, because several findings can share an artifact.

      published_versions - versions listed in maven-metadata.xml
      exists             - whether the JAR itself can be downloaded
      known_vulns        - vulnerabilities OSV.dev lists for one version
                           (informational only; it never gates selection)
    """

    def __init__(self, timeout: int = 20) -> None:
        self._checker = MavenJarAvailabilityChecker(timeout=timeout)
        self._osv = OsvClient(timeout=timeout)
        self._published: dict[tuple[str, str], list[str] | None] = {}
        self._errors: dict[tuple[str, str], str] = {}
        self._exists: dict[tuple[str, str, str], bool] = {}
        self._vulns: dict[tuple[str, str, str], list[str] | None] = {}

    def published_versions(self, group: str, artifact: str) -> list[str] | None:
        """Return the published versions, [] if the artifact is not published
        under this group, or None if Maven Central could not be queried (see
        lookup_error)."""
        key = (group, artifact)
        if key not in self._published:
            try:
                self._published[key] = self._checker.published_versions(group, artifact)
            except Exception as e:
                self._published[key] = None
                self._errors[key] = f'{type(e).__name__}: {e}'
        return self._published[key]

    def lookup_error(self, group: str, artifact: str) -> str:
        """Return why published_versions returned None, or ''."""
        return self._errors.get((group, artifact), '')

    def exists(self, group: str, artifact: str, version: str) -> bool:
        key = (group, artifact, version)
        if key not in self._exists:
            self._exists[key] = self._checker.exists(group, artifact, version)
        return self._exists[key]

    def known_vulns(self, group: str, artifact: str, version: str) -> list[str] | None:
        key = (group, artifact, version)
        if key not in self._vulns:
            self._vulns[key] = self._osv.known_vulns(group, artifact, version)
        return self._vulns[key]


# ---------------------------------------------------------------------------
# Shared parsing helpers
# ---------------------------------------------------------------------------

def _latest_fixed_version(fixed_version_field: str) -> str:
    """Return the highest fixed version from a Trivy FixedVersion field.

    Trivy may report a comma-separated list (e.g. '2.18.8, 2.21.4' or
    '10.14.2.1, 10.16.1.2, 10.15.2.1').  The list is not guaranteed to be
    in ascending order, so all entries are compared using _version_key and
    the maximum is returned.
    """
    if not fixed_version_field:
        return ''
    parts = [p.strip() for p in fixed_version_field.split(',') if p.strip()]
    if not parts:
        return fixed_version_field.strip()
    return sorted(parts, key=_version_key)[-1]


# ---------------------------------------------------------------------------
# Version parsing and selection (shared by direct and indirect resolution)
# ---------------------------------------------------------------------------

SCOPE_MAJOR = 'major'
SCOPE_MINOR = 'minor'
DIRECT_SCOPES = (SCOPE_MAJOR, SCOPE_MINOR)

# Qualifiers that mark a pre-release; such versions are never selected
_PRERELEASE_RE = re.compile(
    r'^(alpha|beta|rc|cr|m|milestone|snapshot|dev|ea|preview|pre)\d*$', re.IGNORECASE
)
# Qualifiers that mark a stable release and carry no other meaning
_STABLE_QUALIFIER_RE = re.compile(r'^(final|ga|release|sp\d*)$', re.IGNORECASE)
_LEADING_NUMBERS_RE = re.compile(r'\d+(?:\.\d+)*')
_QUALIFIER_UNIT_RE = re.compile(r'[A-Za-z]+\d*|\d+')

# Number of vulnerabilities listed per entry from OSV.dev
OSV_DISPLAY_LIMIT = 10


@dataclass(frozen=True)
class ParsedVersion:
    """A version split into its numeric part, flavour and pre-release flag.

    numbers    - the leading dotted integers, e.g. (10, 16, 1, 2) for '10.16.1.2'
    flavour    - qualifiers that distinguish builds of the same release, e.g.
                 'jre' or 'android' for Guava, 'jdk8' for JLine; '' if none
    prerelease - True for alpha, beta, rc, cr, milestone, snapshot, dev, ea,
                 preview and pre versions
    Stable qualifiers (final, ga, release, sp<n>) are neither flavour nor
    pre-release.
    """
    numbers: tuple
    flavour: str
    prerelease: bool

    @property
    def major(self) -> int:
        return self.numbers[0] if self.numbers else -1

    @property
    def minor(self) -> int:
        return self.numbers[1] if len(self.numbers) > 1 else 0

    @property
    def value(self) -> tuple:
        """The numbers without trailing zeros, so 2.21 and 2.21.0 compare equal."""
        numbers = list(self.numbers)
        while numbers and numbers[-1] == 0:
            numbers.pop()
        return tuple(numbers)


def _parse_version(version: str) -> ParsedVersion:
    match = _LEADING_NUMBERS_RE.match(version)
    if not match:
        return ParsedVersion(numbers=(), flavour='', prerelease=False)
    numbers = tuple(int(n) for n in match.group().split('.'))

    flavour: list[str] = []
    prerelease = False
    for unit in _QUALIFIER_UNIT_RE.findall(version[match.end():]):
        if _PRERELEASE_RE.match(unit):
            prerelease = True
        elif not _STABLE_QUALIFIER_RE.match(unit):
            flavour.append(unit.lower())
    return ParsedVersion(numbers=numbers, flavour='-'.join(flavour), prerelease=prerelease)


def _split_versions(fixed_version_field: str) -> list[str]:
    """Split a Trivy FixedVersion field ('2.18.8, 2.21.4, 3.1.4') into versions."""
    return [p.strip() for p in fixed_version_field.split(',') if p.strip()]


def _usable_recommendations(installed: str, recommended: list[str]) -> list[str]:
    """Return the recommended versions that are stable and newer than *installed*."""
    installed_value = _parse_version(installed).value
    usable = []
    for version in recommended:
        parsed = _parse_version(version)
        if parsed.numbers and not parsed.prerelease and parsed.value > installed_value:
            usable.append(version)
    return usable


@dataclass
class DirectSelection:
    applied: str = ''              # version to patch to; '' when none qualifies
    highest_recommended: str = ''  # highest version Trivy recommends
    cap_label: str = ''            # series the applied version was capped to, e.g. '2.x'


def _select_direct_version(
    installed: str,
    recommended: list[str],
    available: list[str],
    scope: str,
) -> DirectSelection:
    """Select the version to patch *installed* to.

    *recommended* holds every fixed version Trivy lists across the CVEs of the
    artifact and *available* the versions that can be downloaded.

      1. Ignore recommendations that are pre-releases or not newer than
         *installed*.  The highest of the rest is the target series.
      2. The cap is the target's major series when it is in the installed major
         (scope 'major'); otherwise it is the target's major.minor series.
      3. Candidates are stable versions newer than *installed*, with the same
         flavour as *installed* (a 'jre' build is never replaced by an
         'android' build), in the installed major or a recommended major, and
         within the cap.
      4. A candidate in a different major must itself meet a recommendation of
         that major; otherwise the move to a new major would not fix anything.
      5. The highest candidate wins.
    """
    installed_parsed = _parse_version(installed)
    usable = _usable_recommendations(installed, recommended)
    if not usable:
        highest = max(recommended, key=_version_key) if recommended else ''
        return DirectSelection(highest_recommended=highest)

    parsed_usable = {r: _parse_version(r) for r in usable}
    highest = max(usable, key=lambda r: (parsed_usable[r].value, _version_key(r)))
    target = parsed_usable[highest]
    if target.major == installed_parsed.major and scope == SCOPE_MAJOR:
        cap: tuple = (target.major,)
    else:
        cap = (target.major, target.minor)
    allowed_majors = {installed_parsed.major} | {p.major for p in parsed_usable.values()}

    best = ''
    best_key: tuple | None = None
    for version in available:
        parsed = _parse_version(version)
        if (
            not parsed.numbers
            or parsed.prerelease
            or parsed.flavour != installed_parsed.flavour
            or parsed.value <= installed_parsed.value
            or parsed.major not in allowed_majors
            or (parsed.numbers + (0,) * len(cap))[:len(cap)] > cap
        ):
            continue
        if parsed.major != installed_parsed.major and not any(
            parsed.major == r.major and parsed.value >= r.value
            for r in parsed_usable.values()
        ):
            continue
        key = (parsed.value, _version_key(version))
        if best_key is None or key > best_key:
            best, best_key = version, key

    cap_label = ''
    if best:
        best_major = _parse_version(best).major
        cap_label = (
            f'{cap[0]}.{cap[1]}.x' if len(cap) == 2 and best_major == cap[0]
            else f'{best_major}.x'
        )
    return DirectSelection(applied=best, highest_recommended=highest, cap_label=cap_label)


def _cve_addressed(cve_recommended: list[str], applied: str, installed: str) -> bool:
    """True when *applied* meets a fixed version Trivy lists for the CVE.

    A fix only counts when it is in the same major series as *applied*: Trivy
    lists one fixed version per release series and a fix in one series says
    nothing about another.  Fixes not newer than *installed* belong to older
    release series and do not count either.
    """
    applied_parsed = _parse_version(applied)
    for version in _usable_recommendations(installed, cve_recommended):
        parsed = _parse_version(version)
        if parsed.major == applied_parsed.major and applied_parsed.value >= parsed.value:
            return True
    return False


def _unpublished_majors(installed: str, recommended: list[str], available: list[str]) -> list[int]:
    """Return recommended major series with no published version at all.

    These are usually published under a different group ID.
    """
    published = {_parse_version(v).major for v in available}
    return sorted({
        _parse_version(r).major
        for r in _usable_recommendations(installed, recommended)
        if _parse_version(r).major not in published
    })


def _format_osv_result(vulns: list | None) -> str:
    if vulns is None:
        return 'query failed'
    if not vulns:
        return 'none'
    shown = ', '.join(vulns[:OSV_DISPLAY_LIMIT])
    if len(vulns) > OSV_DISPLAY_LIMIT:
        shown += f', ... and {len(vulns) - OSV_DISPLAY_LIMIT} more'
    return f'{len(vulns)} - {shown}'


# ---------------------------------------------------------------------------
# Shared report helpers
# ---------------------------------------------------------------------------

def _cve_from_vuln(vuln: dict, target_version: str = '') -> CveRef:
    return CveRef(
        vulnerability_id=vuln.get('VulnerabilityID', ''),
        pkg_name=vuln.get('PkgName', ''),
        pkg_path=vuln.get('PkgPath', ''),
        installed_version=vuln.get('InstalledVersion', ''),
        fixed_version=vuln.get('FixedVersion') or '',
        target_version=target_version,
        status=vuln.get('Status', ''),
        severity=vuln.get('Severity', ''),
        title=vuln.get('Title', ''),
        primary_url=vuln.get('PrimaryURL', ''),
    )


def _add_unique_cve(cves: list, cve: CveRef) -> None:
    """Append *cve* unless an identical report entry (same CVE, package, path) exists."""
    key = (cve['vulnerability_id'], cve['pkg_name'], cve['installed_version'], cve['pkg_path'])
    for existing in cves:
        if (
            existing['vulnerability_id'], existing['pkg_name'],
            existing['installed_version'], existing['pkg_path'],
        ) == key:
            return
    cves.append(cve)


def _unique_by_id(cves: list) -> list:
    """Return *cves* with repeats of the same vulnerability ID removed.

    The same CVE is reported once per JAR path; compact listings show it once.
    """
    seen: set = set()
    unique: list = []
    for cve in cves:
        if cve['vulnerability_id'] not in seen:
            seen.add(cve['vulnerability_id'])
            unique.append(cve)
    return unique


def _group_by_library(cves: list) -> dict:
    """Group CVEs by (package name, installed version), preserving order."""
    groups: dict = {}
    for cve in cves:
        groups.setdefault((cve['pkg_name'], cve['installed_version']), []).append(cve)
    return groups


def _format_cve_detail(cve: CveRef) -> str:
    lines = [
        f"  Vulnerability ID : {cve['vulnerability_id']}",
        f"  Severity         : {cve['severity']}",
        f"  Package          : {cve['pkg_name']}",
    ]
    if cve['pkg_path']:
        lines.append(f"  Path             : {cve['pkg_path']}")
    lines += [
        f"  Installed        : {cve['installed_version']}",
        f"  Fixed Version    : {cve['fixed_version'] or '(none available)'}",
        f"  Status           : {cve['status']}",
        f"  Title            : {cve['title']}",
        f"  URL              : {cve['primary_url']}",
    ]
    return '\n'.join(lines)


def _format_cve_line(cve: CveRef, indent: str = '    ') -> str:
    return f"{indent}- {cve['vulnerability_id']}  [{cve['severity']}]  {cve['title']}"


def _cve_detail_lines(cves: list) -> list[str]:
    lines: list[str] = []
    for cve in cves:
        lines.append(_format_cve_detail(cve))
        lines.append('')
    return lines


def _report_header(title: str, source: str) -> list[str]:
    timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return [
        '=' * 72,
        title,
        f'Generated : {timestamp}',
        f'Source    : {source}',
        '=' * 72,
        '',
    ]


def _main_heading(text: str) -> list[str]:
    return ['=' * 72, text, '=' * 72, '']


def _sub_heading(text: str, description: list[str]) -> list[str]:
    return [text, '-' * 72, *description, '']


# A summary row is (code, label, entry count, CVE count), e.g. ('1.A', 'Patched', 3, 7)
SummaryRow = tuple[str, str, int, int]


def _format_summary_row(row: SummaryRow) -> str:
    code, label, entries, cves = row
    return f'  {code}  {label:<46} {entries:>3} item(s)  {cves:>4} CVE(s)'


def _summary_block(rows: list[SummaryRow]) -> list[str]:
    return ['SUMMARY', '-' * 72, *[_format_summary_row(r) for r in rows], '']


def _write_lines(report_path: str, lines: list[str]) -> None:
    with open(report_path, 'w') as fh:
        fh.write('\n'.join(lines) + '\n')


# ---------------------------------------------------------------------------
# OS package parser
# ---------------------------------------------------------------------------

class OsVulnerabilityParser:
    """Parses the os-pkgs result from a Trivy JSON report.

    Produces one OsFinding per (package, installed version).  A finding with
    fixed CVEs is patched to the highest fixed version across those CVEs;
    CVEs with no fix yet are reported separately.
    """

    OS_CLASS = 'os-pkgs'

    def __init__(self, vuln_json_path: str) -> None:
        self._vuln_json_path = vuln_json_path
        self._vulnerabilities: list[dict] = []
        self._source_image: str = ''

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _load(self) -> None:
        with open(self._vuln_json_path, 'r') as fh:
            data = json.load(fh)

        self._source_image = data.get('ArtifactName', os.path.basename(self._vuln_json_path))

        os_result = next(
            (r for r in data.get('Results', []) if r.get('Class') == self.OS_CLASS),
            None,
        )
        if os_result is None:
            raise ValueError(
                f'No result with Class="{self.OS_CLASS}" found in {self._vuln_json_path}'
            )

        self._vulnerabilities = os_result.get('Vulnerabilities') or []

    # ------------------------------------------------------------------
    # Classification
    # ------------------------------------------------------------------

    def _classify(self) -> list[OsFinding]:
        findings: dict[tuple[str, str], OsFinding] = {}

        for vuln in self._vulnerabilities:
            pkg_name: str = vuln.get('PkgName', '')
            installed: str = vuln.get('InstalledVersion', '')
            fixed_raw: str = vuln.get('FixedVersion') or ''
            status: str = vuln.get('Status', '')

            finding = findings.setdefault(
                (pkg_name, installed),
                OsFinding(name=pkg_name, installed_version=installed),
            )

            target = _latest_fixed_version(fixed_raw) if status == 'fixed' else ''
            cve = _cve_from_vuln(vuln, target)

            if target:
                _add_unique_cve(finding.fixed_cves, cve)
                if (
                    not finding.applied_version
                    or _version_key(target) > _version_key(finding.applied_version)
                ):
                    finding.applied_version = target
            else:
                _add_unique_cve(finding.unfixed_cves, cve)

        return list(findings.values())

    # ------------------------------------------------------------------
    # Report writing
    # ------------------------------------------------------------------

    @staticmethod
    def _summary_rows(findings: list[OsFinding]) -> list[SummaryRow]:
        patched = [f for f in findings if f.applied_version]
        unpatched = [f for f in findings if f.unfixed_cves]
        return [
            ('1.A', 'Patched', len(patched),
             sum(len(_unique_by_id(f.fixed_cves)) for f in patched)),
            ('1.B', 'No fix available', len(unpatched),
             sum(len(f.unfixed_cves) for f in unpatched)),
        ]

    def _write_report(self, report_path: str, findings: list[OsFinding]) -> None:
        patched = [f for f in findings if f.applied_version]
        unpatched = [f for f in findings if f.unfixed_cves]

        lines: list[str] = _report_header(
            'OS Package Vulnerability Remediation Report', self._source_image
        )
        lines += _summary_block(self._summary_rows(findings))

        lines += _main_heading('1. OS PACKAGES')

        lines += _sub_heading('A. Patched', [
            'These Alpine apk packages are updated to the version shown. Each',
            'entry lists the CVEs the update addresses.',
        ])
        if patched:
            for finding in patched:
                fixed = _unique_by_id(finding.fixed_cves)
                lines += [
                    f'  Package : {finding.name}',
                    f'  Update  : {finding.installed_version} -> {finding.applied_version}',
                    f'  CVEs addressed ({len(fixed)}):',
                    *[_format_cve_line(c) for c in fixed],
                    '',
                ]
        else:
            lines += ['  (none)', '']

        lines += _sub_heading('B. No fix available', [
            'These Alpine apk packages have no fixed version released yet and',
            'remain unpatched. Monitor these CVEs and update once a fix becomes',
            'available.',
        ])
        if unpatched:
            for finding in unpatched:
                lines += [
                    f'  Package : {finding.name} @ {finding.installed_version} '
                    f'({len(finding.unfixed_cves)} CVE(s))',
                    '',
                    *_cve_detail_lines(finding.unfixed_cves),
                ]
        else:
            lines += ['  (none)', '']

        lines += ['=' * 72]
        _write_lines(report_path, lines)

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(
        self,
        output_json_path: str,
        report_path: str,
    ) -> None:
        self._load()
        findings = self._classify()

        os_updates = [
            OsUpdateEntry(
                name=f.name,
                versions={'old': f.installed_version, 'new': f.applied_version},
            )
            for f in findings if f.applied_version
        ]
        with open(output_json_path, 'w') as fh:
            json.dump(os_updates, fh, indent=2)

        print(f'\nOS output JSON written to: {output_json_path}')
        print(f'  Fixed updates  : {len(os_updates)}')

        self._write_report(report_path, findings)
        print(f'OS report written to: {report_path}')
        for row in self._summary_rows(findings):
            print(_format_summary_row(row))


# ---------------------------------------------------------------------------
# Java vulnerability parser
# ---------------------------------------------------------------------------

class JarVulnerabilityParser:
    JAVA_TARGET = 'Java'

    def __init__(self, vuln_json_path: str) -> None:
        self._vuln_json_path = vuln_json_path
        self._vulnerabilities: list[dict] = []
        self._source_image: str = ''

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _load(self) -> None:
        with open(self._vuln_json_path, 'r') as fh:
            data = json.load(fh)

        self._source_image = data.get('ArtifactName', os.path.basename(self._vuln_json_path))

        java_result = next(
            (r for r in data.get('Results', []) if r.get('Target') == self.JAVA_TARGET),
            None
        )
        if java_result is None:
            raise ValueError(
                f'No result with Target="{self.JAVA_TARGET}" found in {self._vuln_json_path}'
            )

        self._vulnerabilities = java_result.get('Vulnerabilities') or []

    # ------------------------------------------------------------------
    # Parsing helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _split_pkg_name(pkg_name: str) -> tuple[str, str]:
        """Return (group, name) from 'group:name'.  Falls back to ('', pkg_name)."""
        if ':' in pkg_name:
            group, _, name = pkg_name.partition(':')
            return group, name
        return '', pkg_name

    @staticmethod
    def _jar_filename(pkg_path: str) -> str:
        """Return the bare filename component of a PkgPath value."""
        return pkg_path.split('/')[-1] if '/' in pkg_path else pkg_path

    @staticmethod
    def _is_skipped(jar_filename: str, skip_prefixes: list[str]) -> bool:
        return any(jar_filename.startswith(prefix) for prefix in skip_prefixes)

    @staticmethod
    def _unresolvable_note(finding: DirectFinding) -> str:
        """Build the section 1.C note explaining why CVEs could not be addressed."""
        if not finding.published_checked:
            parts = [
                f'Only the versions Trivy recommends were considered for {finding.pkg_name} '
                f'(--resolve-direct was not used), and none qualifies.'
            ]
        elif finding.metadata_error:
            parts = [
                f'The published versions of {finding.pkg_name} could not be read from '
                f'Maven Central ({finding.metadata_error}).  This is a network or '
                f'environment problem, not a statement about the package; re-run once '
                f'Maven Central is reachable.'
            ]
        elif not finding.metadata_available:
            parts = [
                f'Maven Central lists no versions of {finding.pkg_name} under group '
                f'{finding.group}.'
            ]
        else:
            parts = [
                f'No version published for {finding.pkg_name} on Maven Central meets the '
                f'recommended fixed version(s) within the version rules.'
            ]

        for major in finding.unpublished_majors:
            parts.append(
                f'No {major}.x version is published under group {finding.group}.  New '
                f'major versions are often published under a different group ID; check '
                f'whether {finding.name} {major}.x is available under another group.'
            )

        if finding.applied_version:
            parts.append(
                f'The JAR was patched to {finding.applied_version} instead; '
                f'the CVEs listed below remain unaddressed.'
            )
        else:
            parts.append('No update was applied for this package.')

        return '  '.join(parts)

    # ------------------------------------------------------------------
    # Classification
    # ------------------------------------------------------------------

    def _classify(
        self,
        skip_prefixes: list[str],
    ) -> tuple[list[DirectFinding], list[IndirectFinding]]:
        """Group vulnerabilities into one finding per (artifact, installed version)
        for direct dependencies and one finding per outer JAR for indirect ones.

        No network access happens here.  Direct findings carry the CVEs Trivy has
        a fix for in fixable_cves; see _resolve_direct for version selection.
        Indirect findings are returned unresolved; see _resolve_indirect.
        """
        direct: dict[tuple[str, str, str], DirectFinding] = {}
        indirect: dict[str, IndirectFinding] = {}

        for vuln in self._vulnerabilities:
            pkg_name_full: str = vuln.get('PkgName', '')
            pkg_path: str = vuln.get('PkgPath', '')
            installed: str = vuln.get('InstalledVersion', '')
            fixed_raw: str = vuln.get('FixedVersion') or ''
            status: str = vuln.get('Status', '')

            group, pkg_name = self._split_pkg_name(pkg_name_full)
            jar_filename = self._jar_filename(pkg_path)
            is_direct = pkg_name in jar_filename

            if not is_direct:
                indirect_finding = indirect.setdefault(
                    jar_filename,
                    IndirectFinding(
                        jar_filename=jar_filename,
                        skipped=self._is_skipped(jar_filename, skip_prefixes),
                    ),
                )
                _add_unique_cve(indirect_finding.cves, _cve_from_vuln(vuln))
                continue

            finding = direct.setdefault(
                (group, pkg_name, installed),
                DirectFinding(group=group, name=pkg_name, installed_version=installed),
            )
            if jar_filename not in finding.jar_filenames:
                finding.jar_filenames.append(jar_filename)

            cve = _cve_from_vuln(vuln)
            if status == 'fixed' and _split_versions(fixed_raw):
                _add_unique_cve(finding.fixable_cves, cve)
            else:
                _add_unique_cve(finding.unfixed_cves, cve)

        return list(direct.values()), list(indirect.values())

    @staticmethod
    def _resolve_direct(
        findings: list[DirectFinding],
        resolver: 'DirectVersionResolver | None',
        scope: str,
        show_alternative: bool = False,
    ) -> None:
        """Select the version each direct finding is patched to.

        With a *resolver* the candidates are the versions published on Maven
        Central and the selected version's known vulnerabilities are looked up
        on OSV.dev.  Without one, the only candidates are the versions Trivy
        recommends.  Either way the choice follows _select_direct_version.
        """
        for finding in findings:
            if not finding.fixable_cves:
                continue

            installed = finding.installed_version
            recommended = sorted(
                {v for c in finding.fixable_cves for v in _split_versions(c['fixed_version'])},
                key=_version_key,
            )

            if resolver is None:
                available = list(recommended)
            else:
                print(f'  Resolving {finding.pkg_name}@{installed} ...', end=' ', flush=True)
                fetched = resolver.published_versions(finding.group, finding.name)
                available = fetched or []
                finding.published_checked = True
                finding.metadata_available = bool(available)
                if fetched is None:
                    finding.metadata_error = (
                        resolver.lookup_error(finding.group, finding.name) or 'unknown error'
                    )
                if available:
                    finding.unpublished_majors = _unpublished_majors(
                        installed, recommended, available
                    )

            def select(selection_scope: str) -> DirectSelection:
                """Select a version, discarding any whose JAR cannot be fetched."""
                candidates = list(available)
                chosen = _select_direct_version(
                    installed, recommended, candidates, selection_scope
                )
                while (
                    resolver is not None and chosen.applied
                    and not resolver.exists(finding.group, finding.name, chosen.applied)
                ):
                    candidates = [v for v in candidates if v != chosen.applied]
                    chosen = _select_direct_version(
                        installed, recommended, candidates, selection_scope
                    )
                return chosen

            selection = select(scope)
            finding.highest_recommended = selection.highest_recommended
            finding.cap_label = selection.cap_label

            for cve in finding.fixable_cves:
                if selection.applied and _cve_addressed(
                    _split_versions(cve['fixed_version']), selection.applied, installed
                ):
                    cve['target_version'] = selection.applied
                    finding.fixed_cves.append(cve)
                else:
                    finding.residual_cves.append(cve)
            # A version that addresses none of the CVEs is not worth applying
            if finding.fixed_cves:
                finding.applied_version = selection.applied

            if finding.applied_version and resolver is not None:
                finding.osv_checked = True
                finding.osv_vulns = resolver.known_vulns(
                    finding.group, finding.name, finding.applied_version
                )

            if show_alternative:
                other = SCOPE_MINOR if scope == SCOPE_MAJOR else SCOPE_MAJOR
                alternative = select(other).applied
                if alternative != finding.applied_version:
                    finding.alternative_version = alternative
                    finding.alternative_scope = other

            if resolver is not None:
                if finding.metadata_error:
                    print(
                        f'-> no published version meets the recommendation '
                        f'(unable to read Maven metadata: {finding.metadata_error})'
                    )
                elif not finding.applied_version:
                    print('-> no published version meets the recommendation')
                elif finding.applied_version != finding.highest_recommended:
                    print(
                        f'-> {finding.applied_version} '
                        f'(Trivy recommended {finding.highest_recommended})'
                    )
                else:
                    print(f'-> {finding.applied_version}')

        unreadable = [f for f in findings if f.metadata_error]
        if unreadable:
            print(
                f'\nWARNING: Unable to query Maven Central for {len(unreadable)} '
                f'direct dependenc{"y" if len(unreadable) == 1 else "ies"}; no update '
                f'was applied and they are listed in section 1.C (No published version '
                f'meets the recommendation).  This is not a statement about the packages.  '
                f'First error: {unreadable[0].metadata_error}\n'
            )

    @staticmethod
    def _resolve_indirect(
        findings: list[IndirectFinding],
        resolve_indirect: bool,
        resolver_timeout: int,
    ) -> None:
        """Attach an OuterJarResolution to every non-skipped indirect finding."""
        pending = sorted(
            (f for f in findings if not f.skipped), key=lambda f: f.jar_filename
        )
        if not pending:
            return

        if not resolve_indirect:
            # Treat all indirect as unresolved when --resolve-indirect not given
            for finding in pending:
                finding.resolution = OuterJarResolution(
                    jar_filename=finding.jar_filename,
                    group='', artifact='', installed_version='', new_version='',
                    classifier='',
                    resolution_note='Pass --resolve-indirect to attempt automatic resolution.',
                    vulns=finding.cves,
                )
            return

        resolver = MavenOuterJarResolver(timeout=resolver_timeout)
        for finding in pending:
            print(f'  Resolving {finding.jar_filename} ...', end=' ', flush=True)
            resolution = resolver.resolve(finding.jar_filename, finding.cves)
            finding.resolution = resolution
            if resolution['new_version']:
                print(f"-> {resolution['new_version']}")
            elif resolution['group']:
                # Group was resolved but no newer version exists
                print(f"-> no upgrade available ({resolution['resolution_note']})")
            else:
                print(f"-> unresolved ({resolution['resolution_note']})")

    # ------------------------------------------------------------------
    # Report writing
    # ------------------------------------------------------------------

    @staticmethod
    def _direct_sections(findings: list[DirectFinding]) -> tuple[list, list, list]:
        return (
            [f for f in findings if f.applied_version],
            [f for f in findings if f.unfixed_cves],
            [f for f in findings if f.residual_cves],
        )

    @staticmethod
    def _indirect_sections(findings: list[IndirectFinding]) -> tuple[list, list, list, list]:
        ordered = sorted(findings, key=lambda f: f.jar_filename)
        return tuple(  # type: ignore[return-value]
            [f for f in ordered if f.disposition == disposition]
            for disposition in (
                INDIRECT_PATCHED, INDIRECT_AT_LATEST, INDIRECT_SKIPPED, INDIRECT_UNRESOLVED,
            )
        )

    @staticmethod
    def _summary_rows(
        direct: list[DirectFinding],
        indirect: list[IndirectFinding],
    ) -> list[SummaryRow]:
        d_a, d_b, d_c = JarVulnerabilityParser._direct_sections(direct)
        i_a, i_b, i_c, i_d = JarVulnerabilityParser._indirect_sections(indirect)

        def fixed(fs): return sum(len(_unique_by_id(f.fixed_cves)) for f in fs)
        def unfixed(fs): return sum(len(f.unfixed_cves) for f in fs)
        def residual(fs): return sum(len(_unique_by_id(f.residual_cves)) for f in fs)
        def cves(fs): return sum(len(_unique_by_id(f.cves)) for f in fs)

        return [
            ('1.A', 'Direct: Patched', len(d_a), fixed(d_a)),
            ('1.B', 'Direct: No fix available', len(d_b), unfixed(d_b)),
            ('1.C', 'Direct: No version meets recommendation', len(d_c), residual(d_c)),
            ('2.A', 'Indirect: Patched (CVEs unverified)', len(i_a), cves(i_a)),
            ('2.B', 'Indirect: Outer JAR at latest in series', len(i_b), cves(i_b)),
            ('2.C', 'Indirect: Skipped (--skip-prefixes)', len(i_c), cves(i_c)),
            ('2.D', 'Indirect: Resolution failed', len(i_d), cves(i_d)),
        ]

    @staticmethod
    def _direct_patched_lines(finding: DirectFinding) -> list[str]:
        applied = finding.applied_version
        lines = [
            f'  Package     : {finding.pkg_name}',
            f'  Update      : {finding.installed_version} -> {applied}',
            f"  JAR file(s) : {', '.join(finding.jar_filenames)}",
        ]
        recommended = finding.highest_recommended
        if recommended and recommended != applied:
            lines.append(f'  Substituted : {recommended} (Trivy recommended)')
            if _parse_version(applied).value > _parse_version(recommended).value:
                lines.append(
                    f'  Reason      : Newer version available; {applied} is the highest '
                    f'stable {finding.cap_label} on Maven Central'
                )
            else:
                lines.append(
                    f'  Reason      : Unable to use recommended {recommended} within the '
                    f'version rules; {applied} is the highest stable version that qualifies'
                )
        if finding.alternative_version is not None:
            alternative = finding.alternative_version or '(no version qualifies)'
            lines.append(
                f'  Alternative : {alternative} '
                f'(--direct-scope {finding.alternative_scope})'
            )
        if _parse_version(finding.installed_version).major != _parse_version(applied).major:
            lines.append(
                '  Warning     : the applied version is in a different major version '
                'series from the installed version'
            )
        if finding.osv_checked:
            lines.append(
                f'  Known vulnerabilities in {applied} (OSV.dev): '
                f'{_format_osv_result(finding.osv_vulns)}'
            )
        fixed = _unique_by_id(finding.fixed_cves)
        lines.append(f'  CVEs addressed ({len(fixed)}):')
        lines += [_format_cve_line(c) for c in fixed]
        lines.append('')
        return lines

    def _direct_residual_lines(self, finding: DirectFinding) -> list[str]:
        residual = _unique_by_id(finding.residual_cves)
        return [
            f'  Package     : {finding.pkg_name}',
            f'  Installed   : {finding.installed_version}',
            f'  Recommended : {finding.highest_recommended or "(none)"}  (highest recommended by Trivy)',
            f'  Patched to  : {finding.applied_version or "(none)"}',
            f'  Note        : {self._unresolvable_note(finding)}',
            f'  Unaddressed CVEs ({len(residual)}):',
            '',
            *_cve_detail_lines(residual),
        ]

    @staticmethod
    def _indirect_cve_lines(finding: IndirectFinding, compact: bool) -> list[str]:
        lines: list[str] = []
        for (pkg_name, installed), cves in _group_by_library(finding.cves).items():
            if compact:
                cves = _unique_by_id(cves)
            lines.append(f'  Bundled library: {pkg_name}@{installed} ({len(cves)} CVE(s))')
            if compact:
                lines += [_format_cve_line(c) for c in cves]
                lines.append('')
            else:
                lines.append('')
                lines += _cve_detail_lines(cves)
        return lines

    def _write_report(
        self,
        report_path: str,
        direct: list[DirectFinding],
        indirect: list[IndirectFinding],
    ) -> None:
        d_a, d_b, d_c = self._direct_sections(direct)
        i_a, i_b, i_c, i_d = self._indirect_sections(indirect)

        lines: list[str] = _report_header('Vulnerability Remediation Report', self._source_image)
        lines += _summary_block(self._summary_rows(direct, indirect))

        # ---------------------------------------------------------------
        # 1. Direct
        # ---------------------------------------------------------------
        lines += _main_heading('1. DIRECT DEPENDENCIES')

        lines += _sub_heading('A. Patched', [
            'These libraries have their own JAR in the image.  The JAR is replaced',
            'with the version shown, selected from the versions published on Maven',
            'Central.  Each entry lists the CVEs the update addresses.',
        ])
        if d_a:
            for finding in d_a:
                lines += self._direct_patched_lines(finding)
        else:
            lines += ['  (none)', '']

        lines += _sub_heading('B. No fix available', [
            'These libraries have a direct JAR file in the image but no fixed',
            'version has been released yet.  Monitor these CVEs and update',
            'once a fix becomes available.',
        ])
        if d_b:
            for finding in d_b:
                lines += [
                    f'  Package : {finding.pkg_name} @ {finding.installed_version} '
                    f'({len(finding.unfixed_cves)} CVE(s))',
                    '',
                    *_cve_detail_lines(finding.unfixed_cves),
                ]
        else:
            lines += ['  (none)', '']

        lines += _sub_heading('C. No published version meets the recommendation', [
            'A fixed version exists, but no version published on Maven Central under',
            'the same group satisfies the recommendation and the version rules.',
            'Manual remediation is required.',
        ])
        if d_c:
            for finding in d_c:
                lines += self._direct_residual_lines(finding)
        else:
            lines += ['  (none)', '']

        # ---------------------------------------------------------------
        # 2. Indirect
        # ---------------------------------------------------------------
        lines += _main_heading('2. INDIRECT DEPENDENCIES')

        lines += _sub_heading('A. Patched (CVEs expected to be addressed, unverified)', [
            'These libraries are bundled inside a shading JAR.  A newer version',
            'of the outer JAR has been found on Maven Central and added to the',
            'dependency-update JSON.  The CVEs are expected to be addressed,',
            'unverified: the newer outer JAR may still bundle a vulnerable copy.',
        ])
        if i_a:
            for finding in i_a:
                res = finding.resolution
                lines += [
                    f'  Outer JAR  : {finding.jar_filename}',
                    f"  Update     : {res['group']}:{res['artifact']} "
                    f"{res['installed_version']} -> {res['new_version']}",
                    f"  Classifier : {res['classifier'] or '(none)'}",
                    f"  Resolution : {res['resolution_note']}",
                    f'  CVEs expected to be addressed, unverified ({len(_unique_by_id(finding.cves))}):',
                    '',
                    *self._indirect_cve_lines(finding, compact=True),
                ]
        else:
            lines += ['  (none)', '']

        lines += _sub_heading('B. Outer JAR already at the latest version in its series', [
            'The outer JAR was resolved on Maven Central but no newer version',
            'exists in the same major version series.',
        ])
        if i_b:
            for finding in i_b:
                lines += [
                    f'  Outer JAR  : {finding.jar_filename}',
                    f"  Resolution : {finding.resolution['resolution_note']}",
                    '',
                    *self._indirect_cve_lines(finding, compact=False),
                ]
        else:
            lines += ['  (none)', '']

        lines += _sub_heading('C. Skipped (--skip-prefixes match)', [
            'These outer JARs matched a --skip-prefixes entry.  They are',
            'excluded from automatic resolution.  The correct remediation is',
            'a source-level dependency bump and rebuild of the outer project.',
        ])
        if i_c:
            for finding in i_c:
                lines += [
                    f'  Outer JAR  : {finding.jar_filename}',
                    '',
                    *self._indirect_cve_lines(finding, compact=False),
                ]
        else:
            lines += ['  (none)', '']

        lines += _sub_heading('D. Resolution failed', [
            'These outer JARs were unable to be automatically resolved.',
            'Review the resolution note for each and handle manually.',
        ])
        if i_d:
            for finding in i_d:
                lines += [
                    f'  Outer JAR  : {finding.jar_filename}',
                    f"  Resolution : {finding.resolution['resolution_note']}",
                    '',
                    *self._indirect_cve_lines(finding, compact=False),
                ]
        else:
            lines += ['  (none)', '']

        lines += ['=' * 72]
        _write_lines(report_path, lines)

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(
        self,
        output_json_path: str,
        report_path: str,
        resolve_direct: bool,
        resolve_indirect: bool,
        skip_prefixes: list[str],
        resolver_timeout: int,
        direct_scope: str = SCOPE_MAJOR,
        show_alternative: bool = False,
    ) -> None:
        self._load()
        direct, indirect = self._classify(skip_prefixes)
        resolver = DirectVersionResolver(timeout=resolver_timeout) if resolve_direct else None
        self._resolve_direct(direct, resolver, direct_scope, show_alternative)
        self._resolve_indirect(indirect, resolve_indirect, resolver_timeout)

        direct_updates = [
            JarUpdateEntry(
                name=f.name,
                group=f.group,
                versions={'old': f.installed_version, 'new': f.applied_version},
            )
            for f in direct if f.applied_version
        ]
        outer_jar_updates = [
            JarUpdateEntry(
                name=f.resolution['artifact'],
                group=f.resolution['group'],
                versions={
                    'old': f.resolution['installed_version'],
                    'new': f.resolution['new_version'],
                },
            )
            for f in sorted(indirect, key=lambda f: f.jar_filename)
            if f.disposition == INDIRECT_PATCHED
        ]

        all_updates = direct_updates + outer_jar_updates
        with open(output_json_path, 'w') as fh:
            json.dump(all_updates, fh, indent=2)

        print(f'\nOutput JSON written to: {output_json_path}')
        print(f'  Direct updates         : {len(direct_updates)}')
        print(f'  Outer JAR updates      : {len(outer_jar_updates)}')
        print(f'  Total entries          : {len(all_updates)}')

        self._write_report(report_path, direct, indirect)
        print(f'\nReport written to: {report_path}')
        for row in self._summary_rows(direct, indirect):
            print(_format_summary_row(row))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class ParseVulnerabilities:
    @staticmethod
    def _parse_args() -> argparse.Namespace:
        parser = argparse.ArgumentParser(
            description=(
                'Parse a Trivy vulnerability JSON report and produce:\n'
                '  • A Java dependency-update JSON\n'
                '  • An OS package update JSON\n'
                '  • A Java remediation report\n'
                '  • An OS package remediation report'
            ),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument(
            'vulnerability_json',
            type=str,
            help='Path to the Trivy vulnerability JSON file.',
        )
        parser.add_argument(
            'jar_output_json',
            type=str,
            help='Path for the Java dependency-update output JSON file.',
        )
        parser.add_argument(
            'jar_report',
            type=str,
            help='Path for the Java plain-text remediation report.',
        )
        parser.add_argument(
            'os_output_json',
            type=str,
            help='Path for the OS package update output JSON file.',
        )
        parser.add_argument(
            'os_report',
            type=str,
            help='Path for the OS package plain-text remediation report.',
        )
        parser.add_argument(
            '--resolve-indirect',
            action='store_true',
            default=False,
            help=(
                'Attempt to resolve indirect (shaded) dependencies to a newer '
                'outer JAR version on Maven Central.  Requires network access.'
            ),
        )
        parser.add_argument(
            '--skip-prefixes',
            type=str,
            nargs='+',
            default=[],
            metavar='PREFIX',
            help=(
                'One or more filename prefixes for outer JARs that should be '
                'excluded from automatic resolution and written to the report '
                'instead (e.g. cassandra-data-migrator spark-).'
            ),
        )
        parser.add_argument(
            '--resolve-direct',
            action='store_true',
            default=False,
            help=(
                'Select each direct dependency\'s target version from the versions '
                'published on Maven Central: the highest stable version that '
                'satisfies the Trivy recommendation and the --direct-scope rule.  '
                'Also reports the known vulnerabilities (OSV.dev) of the selected '
                'version.  Requires network access.'
            ),
        )
        parser.add_argument(
            '--direct-scope',
            choices=DIRECT_SCOPES,
            default=None,
            help=(
                'How far a direct dependency may move beyond the Trivy recommendation '
                '(requires --resolve-direct).  "major" (default) allows the highest '
                'stable version in the recommended major series; "minor" stops at the '
                'recommended major.minor series.'
            ),
        )
        parser.add_argument(
            '--show-alternative',
            action='store_true',
            default=False,
            help=(
                'For each patched direct dependency, also report the version the '
                'other --direct-scope setting would select, when it differs '
                '(requires --resolve-direct).'
            ),
        )
        parser.add_argument(
            '--resolver-timeout',
            type=int,
            default=20,
            metavar='SECONDS',
            help='Network timeout in seconds for Maven/OSV API calls (default: 20).',
        )
        args = parser.parse_args()
        if not args.resolve_direct:
            if args.direct_scope is not None:
                parser.error('--direct-scope requires --resolve-direct')
            if args.show_alternative:
                parser.error('--show-alternative requires --resolve-direct')
        if args.direct_scope is None:
            args.direct_scope = SCOPE_MAJOR
        return args

    @staticmethod
    def main_cli() -> typing.Literal[0, 1]:
        parsed_args = ParseVulnerabilities._parse_args()

        try:
            print('--- Java vulnerabilities ---')
            java_parser = JarVulnerabilityParser(parsed_args.vulnerability_json)
            java_parser.run(
                output_json_path=parsed_args.jar_output_json,
                report_path=parsed_args.jar_report,
                resolve_direct=parsed_args.resolve_direct,
                resolve_indirect=parsed_args.resolve_indirect,
                skip_prefixes=parsed_args.skip_prefixes,
                resolver_timeout=parsed_args.resolver_timeout,
                direct_scope=parsed_args.direct_scope,
                show_alternative=parsed_args.show_alternative,
            )

            print('\n--- OS package vulnerabilities ---')
            os_parser = OsVulnerabilityParser(parsed_args.vulnerability_json)
            os_parser.run(
                output_json_path=parsed_args.os_output_json,
                report_path=parsed_args.os_report,
            )
        except Exception as e:
            print(f'Error: {e}', file=sys.stderr)
            return 1

        return 0


if __name__ == '__main__':
    sys.exit(ParseVulnerabilities.main_cli())
