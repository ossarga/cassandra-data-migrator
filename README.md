# cassandra-data-migrator

A Docker image for [Cassandra Data Migrator (CDM)](https://github.com/datastax/cassandra-data-migrator), designed to be run by a container orchestrator.

---

## About

This project packages the [DataStax Cassandra Data Migrator](https://github.com/datastax/cassandra-data-migrator) and [Apache Spark](https://spark.apache.org/) into a hardened, production-ready container image.

The image supports three CDM jobs:

| Job | Description |
|---|---|
| `migrate` | Migrates data from an origin Cassandra cluster to a target cluster. |
| `validate` | Compares data between origin and target clusters, reporting differences. |
| `guardrail` | Checks that data in the origin cluster meets guardrail constraints before migration. |

The build pipeline is security-focused. It uses [Trivy](https://trivy.dev/) to scan the initial image for vulnerabilities, then automatically patches both Spark JAR dependencies and Alpine OS packages before producing the final image. The container runs as a non-root user.

---

## Prerequisites

- [Podman](https://podman.io/) (used by the build script). The podman machine must be running, and you must be logged in to `docker.io` (`podman login docker.io`) because the build script pushes the image.
- [Trivy](https://trivy.dev/) (used by the build script for vulnerability scanning)
- [Git](https://git-scm.com/) (used by the build script to label the image and to check release builds)
- A GitHub personal access token (PAT) that can read the CDM package in the [GitHub Package Registry](https://github.com/datastax/cassandra-data-migrator/packages). DataStax does not accept classic PATs, so use a fine-grained token.

`build-image.sh` checks these prerequisites before it builds anything.

---

## GitHub Authentication

The build requires a GitHub PAT to download the CDM JAR. Create a file named `.github-auth` in the repository root with your credentials in `user:token` format:

```
your-github-username:your_personal_access_token
```

> **Note:** `.github-auth` is listed in `.gitignore` and will not be committed. The Dockerfile receives it as a build secret, so the credentials are not stored in the image or its layers.

---

## Versions

The versions that are built are defined in `build/version-config/`. Each file contains a single version number:

| File | Format | Description |
|---|---|---|
| `CDM_VERSION` | `x.y.z` | Version of the CDM JAR to download, for example `6.2.0`. |
| `SPARK_VERSION` | `x.y.z` | Version of Apache Spark to download or use from `build/spark-package/`, for example `4.3.0`. |
| `IMAGE_VERSION` | `<cdm-version>.<build-version>` | Version of the image, for example `6.2.0.1`. The first three numbers must match `CDM_VERSION`. Increment the last number each time you release a new image for the same CDM version. |

The CDM version and Spark version must be compatible. Use the Spark version that the CDM release is built against.

---

## Building the Image

There are two kinds of build, selected with `--build-type`:

| Build type | Image tag | Patch files |
|---|---|---|
| `snapshot` _(default)_ | `<image-version>-snapshot.<commit>.<timestamp>`, for example `6.2.0.1-snapshot.1a2b3c4.20261210093000` | Generated from a Trivy scan, or supplied with `--patch-dir`. |
| `release` | `<image-version>`, for example `6.2.0.1` | Always `build/patch-config/release/`. |

All reports and remediation files are written to `build-artefacts/<image-tag>/`.

### Snapshot Builds — Build, Scan, and Patch

The standard workflow builds the image, scans it with Trivy to identify vulnerable dependencies, then rebuilds with the generated patches applied.

```bash
./build-image.sh
```

This performs the following steps:

1. Builds an initial image (downloading Spark and the CDM JAR).
2. Scans the image with Trivy and saves the report to `build-artefacts/<tag>/unpatched-image_trivy-report_<tag>.amd64.json`.
3. Temporarily copies the Trivy report to `build/patch-reports/` so the Dockerfile can consume it.
4. Rebuilds the image, applying JAR dependency upgrades and OS package updates derived from the Trivy report.
5. Scans the patched image and saves the report to `build-artefacts/<tag>/patched-image_trivy-report_<tag>.amd64.json`.
6. Copies the patch files and remediation reports (`spark-jar-patch.json`, `os-package-patch.json`, `spark-jar-remediation.txt`, `os-package-remediation.txt`) out of the image into `build-artefacts/<tag>/`.
7. Creates and pushes a manifest to `docker.io/ossarga/cassandra-data-migrator` (currently `linux/amd64` only).

The patch files in `build-artefacts/<tag>/` are the files to review and, if you are happy with the result, copy to `build/patch-config/release/` for a release build.

### Patch Directory Mode — Skip the Initial Build

If you already have patch files from a previous build (or have authored them manually), you can skip the initial build and Trivy scan:

```bash
./build-image.sh --patch-dir <path-to-patch-directory>
```

The patch directory must contain both:

- `spark-jar-patch.json` — JAR dependency upgrades to apply to the Spark package.
- `os-package-patch.json` — Alpine OS package upgrades to apply to the final image.

For example, to build with the patch files that were generated by an earlier snapshot build:

```bash
./build-image.sh --patch-dir ./build-artefacts/6.2.0.1-snapshot.1a2b3c4.20261210093000
```

The directory is copied to `build/patch-config/<image-tag>/` for the duration of the build and removed afterwards.

### Release Builds

```bash
./build-image.sh --build-type release
```

A release build skips the initial build and Trivy scan, and uses the patch files in `build/patch-config/release/`. Any `--patch-dir` argument is ignored. Before it builds anything, the script checks that:

- the git working tree has no uncommitted changes to tracked files;
- `HEAD` is tagged `v<IMAGE_VERSION>`, for example `v6.2.0.1`;
- the image tag does not already exist in the registry;
- `build-artefacts/<image-tag>/` is empty or does not exist.

A typical release process is:

1. Run a snapshot build and review the generated patch files in `build-artefacts/<tag>/`.
2. Copy `spark-jar-patch.json` and `os-package-patch.json` to `build/patch-config/release/`, and update `build/version-config/IMAGE_VERSION`.
3. Commit the changes, then tag the commit, for example `git tag v6.2.0.1`.
4. Run `./build-image.sh --build-type release`.

### Failing on Critical Vulnerabilities

```bash
./build-image.sh --fail-on-critical
```

With `--fail-on-critical`, the build fails before the image is pushed if the patched image has any CRITICAL vulnerabilities that have a fix available. The Trivy reports are still written to `build-artefacts/<tag>/`. To suppress a finding, add it to a `.trivyignore` file in the repository root.

Run `./build-image.sh --help` for the full list of options.

---

## Build Options

### Supplying Spark via a Local Archive

By default the Dockerfile downloads Spark from the Apache CDN (`dlcdn.apache.org`) at build time, and falls back to `archive.apache.org` for releases that are no longer on the CDN. The download is verified against the published SHA-512 checksum.

If network access is restricted or you want to pin a specific archive, place the Spark `.tgz` file in the `build/spark-package/` directory before building.

The file must match the naming convention used by the Apache Spark distribution:

```
spark-<SPARK_VERSION>-bin-hadoop3.tgz
```

For example, for Spark 4.3.0:

```
build/spark-package/spark-4.3.0-bin-hadoop3.tgz
```

When the file is present, the Dockerfile skips the download and checksum verification and uses the local archive instead. The archive's contents are not verified, so only use an archive from a trusted source.

The Spark `examples`, `python`, `R` and `data` directories are removed from the image because CDM does not use them.

### Supplying Patch Files via a Directory

Instead of running an initial Trivy scan, you can provide pre-generated patch files using the `--patch-dir` flag or a release build (see [Patch Directory Mode](#patch-directory-mode--skip-the-initial-build) and [Release Builds](#release-builds) above).

The two required files are:

| File | Purpose |
|---|---|
| `spark-jar-patch.json` | Specifies JAR upgrades to apply inside the Spark `jars/` directory. |
| `os-package-patch.json` | Specifies Alpine OS package upgrades to apply in the final image layer. |

Any additional files present in the directory are also copied into the image under `/opt/cassandra-data-migrator/build-artefacts/`.

The `build/patch-config/release/` directory shows the patch file format.

### Supplying a Trivy Report Directly

The Dockerfile also accepts a Trivy JSON report via the `TRIVY_REPORT_FILENAME_ARG` build argument. This is handled automatically by `build-image.sh` in snapshot mode — you do not normally need to set this manually.

If you do invoke `podman build` directly, place the Trivy report in `build/patch-reports/` and pass its filename:

```bash
podman build \
  --secret id=github_auth,src=.github-auth \
  --build-arg CDM_VERSION_ARG="6.2.0" \
  --build-arg SPARK_VERSION_ARG="4.3.0" \
  --build-arg TRIVY_REPORT_FILENAME_ARG="my-trivy-report.json" \
  --tag cassandra-data-migrator:local \
  .
```

---

## Build Arguments

The following `--build-arg` values are accepted by the `Dockerfile`. `build-image.sh` sets them for you.

| Argument | Default | Description |
|---|---|---|
| `CDM_VERSION_ARG` | _(required)_ | Version of the CDM JAR to download, in `x.y.z` format. |
| `SPARK_VERSION_ARG` | _(required)_ | Version of Apache Spark to download or use from `build/spark-package/`, in `x.y.z` format. |
| `TRIVY_REPORT_FILENAME_ARG` | _(empty)_ | Filename of a Trivy JSON report placed in `build/patch-reports/`. Mutually exclusive with `PATCH_CONFIG_DIRECTORY_ARG`. |
| `PATCH_CONFIG_DIRECTORY_ARG` | _(empty)_ | Name of a subdirectory inside `build/patch-config/` containing pre-generated `spark-jar-patch.json` and `os-package-patch.json`. Mutually exclusive with `TRIVY_REPORT_FILENAME_ARG`. |

If neither `TRIVY_REPORT_FILENAME_ARG` nor `PATCH_CONFIG_DIRECTORY_ARG` is set, the image is built without patches.

---

## Running the Container

The image is configured via environment variables and a CDM properties file. The container runs as the non-root user `cdm` (UID/GID `10001`).

### Execution Modes

The `CDM_EXECUTION_MODE` environment variable controls how the container starts:

| Mode | Behaviour |
|---|---|
| `auto` _(default)_ | Applies configuration, then immediately launches the Spark job specified by `CDM_JOB_NAME`. |
| `manual` | Applies configuration and then keeps the container running. Use `spark-submit-cdm <job>` inside the container to launch a job on demand. |

### Key Environment Variables

| Variable | Default | Description |
|---|---|---|
| `CDM_EXECUTION_MODE` | `auto` | Execution mode (`auto` or `manual`). |
| `CDM_JOB_NAME` | `migrate` | Job to run in `auto` mode (`migrate`, `validate`, or `guardrail`). |
| `CDM_DRIVER_MEMORY` | `25G` | Spark driver memory. |
| `CDM_EXECUTOR_MEMORY` | `25G` | Spark executor memory. |
| `CDM_PROPERTIES_FILE` | `$CDM_DETAILED_PROPERTIES` | Path to the CDM properties file used at runtime. |
| `CDM_CREDENTIALS_TARGET_JSON` | _(empty)_ | Path to a JSON file containing `username` and `password` for the target cluster. |
| `CDM_CREDENTIALS_ORIGIN_JSON` | _(empty)_ | Path to a JSON file containing `username` and `password` for the origin cluster. |
| `CMD_SSL_STORE_SETTINGS_JSON` | _(empty)_ | Path to a JSON file containing SSL keystore settings (see [SSL Certificates](#ssl-certificates)). |
| `CDM_LOG4J_CONFIGURATION` | `$CDM_LOG4J_PROPERTIES` | Path to the log4j configuration file (`log4j.properties` or `log4j.xml`). |
| `CDM_VM_LOGGING_LEVEL` | `WARN` | JVM logging level passed to log4j. |

CDM properties can also be set via environment variables prefixed with `CDM_PROPERTY_`. Each variable is mapped to the corresponding CDM property key (underscores converted to dots, lowercased). For example:

```bash
CDM_PROPERTY_SPARK_CDM_CONNECT_ORIGIN_HOST=cassandra-origin.example.com
```

sets the CDM property `spark.cdm.connect.origin.host`.

If the value starts with `env:`, the rest of the value is the name of another environment variable whose value is used instead. For example, `CDM_PROPERTY_SPARK_CDM_CONNECT_ORIGIN_HOST=env:ORIGIN_HOST` sets the property to the value of `ORIGIN_HOST`. The name must be a plain variable name (letters, digits and underscores).

Log4j properties can be overridden with variables prefixed `CDM_LOGGING_`.

A credentials property that is already set with a `CDM_PROPERTY_SPARK_CDM_CONNECT_<ORIGIN|TARGET>_<USERNAME|PASSWORD>` variable takes precedence over the value in the credentials JSON file.

### SSL Certificates

`CMD_SSL_STORE_SETTINGS_JSON` points to a JSON file with one entry per certificate to import. Each entry has the following properties, which are passed to `keytool -import`:

```json
{
  "origin": {
    "alias": "origin-ca",
    "file": "/certs/origin-ca.crt",
    "keystore": "/certs/truststore.jks",
    "storepass": "changeit"
  }
}
```

The keystore location must be writable by the `cdm` user (UID `10001`).

### Writing Configuration Files

When `CDM_PROPERTY_*`, `CDM_LOGGING_*` or credentials settings are supplied, the entrypoint edits the configuration files in place. Only the four configuration files in `/opt/cassandra-data-migrator/` (`cdm.properties`, `cdm-detailed.properties`, `log4j.properties`, `log4j.xml`) are writable by the `cdm` user; everything else under `/opt` is read-only.

If you mount your own properties file over one of these files, it must be writable by UID `10001` when you also use these settings. A read-only mount (`:ro`) only works when the entrypoint has nothing to change in that file.

### Example: Running a Migration (auto mode)

```bash
podman run \
  --rm \
  -v /path/to/cdm-detailed.properties:/opt/cassandra-data-migrator/cdm-detailed.properties:ro \
  -e CDM_JOB_NAME=migrate \
  docker.io/ossarga/cassandra-data-migrator:<tag>
```

### Example: Running in Manual Mode

```bash
podman run \
  -d \
  --name cdm \
  -v /path/to/cdm-detailed.properties:/opt/cassandra-data-migrator/cdm-detailed.properties:ro \
  -e CDM_EXECUTION_MODE=manual \
  docker.io/ossarga/cassandra-data-migrator:<tag>

# Then exec in and run a job:
podman exec -it cdm spark-submit-cdm migrate
```

---

## Image Details

### Labels

| Label | Description |
|---|---|
| `org.opencontainers.image.title` | Image name. |
| `org.opencontainers.image.description` | Image description. |
| `org.opencontainers.image.source` | Source repository. |
| `org.opencontainers.image.version` | Image version (`IMAGE_VERSION`). |
| `org.opencontainers.image.revision` | Git commit the image was built from. A `-dirty` suffix means there were uncommitted changes to tracked files. |
| `org.opencontainers.image.created` | Build time (UTC). |

### Image Layout

| Path | Description |
|---|---|
| `/opt/cassandra-data-migrator/` | CDM JAR, properties files, log4j config, and build artefacts. Owned by root; only the four configuration files are writable by the `cdm` user. |
| `/opt/cassandra-data-migrator/build-artefacts/` | Patch files and remediation reports for the patches applied to the image. |
| `/opt/spark/` | Apache Spark installation (`$SPARK_HOME`). |
| `/var/log/cassandra-data-migrator/` | Default log output directory. Writable by the `cdm` user. |
| `/usr/local/bin/entrypoint.sh` | Container entrypoint — configures CDM and launches Spark. |
| `/usr/local/bin/spark-submit-cdm` | Helper script to submit a CDM Spark job by name. |

---

## Repository Structure

| Path | Description |
|---|---|
| `Dockerfile` | Multi-stage build: download binaries → patch dependencies → final image. |
| `build-image.sh` | Build, scan, and push script. |
| `entrypoint.sh` | Container entrypoint script. |
| `spark-submit-cdm` | Spark job launcher script installed into the image. |
| `build-tools/` | Python scripts used during the build to parse Trivy reports and update JARs/OS packages. |
| `build/version-config/` | `CDM_VERSION`, `SPARK_VERSION` and `IMAGE_VERSION` files that define what is built. |
| `build/patch-config/release/` | Reviewed patch files (`spark-jar-patch.json`, `os-package-patch.json`) used by release builds. |
| `build/patch-reports/` | Temporary location for Trivy reports consumed by the Dockerfile. Contents are not committed. |
| `build/spark-package/` | Drop a local Spark `.tgz` here to avoid downloading it at build time. Contents are not committed. |
| `build-artefacts/` | Build output: Trivy scan results, patch files and remediation reports, organised by image tag. Not committed. |
| `.dockerignore` | Limits the build context to the files the Dockerfile needs. |
| `log4j.properties` / `log4j.xml` | Log4j configuration files bundled into the image. |

---

## License

See [LICENSE](./LICENSE).
