#!/bin/bash

set -eEo pipefail

cd "$(dirname "$0")"

DATE_TIME="$(date +%s)"
GIT_COMMIT=""

IMAGE_VERSION=""
CDM_VERSION=""
SPARK_VERSION=""

IMAGE_TAG=""
readonly IMAGE_NAME=docker.io/ossarga/cassandra-data-migrator

readonly PATCH_DIRECTORY_RELEASE="./build/patch-config/release"
PATCH_DIRECTORY=""
PATCH_DIRECTORY_TEMP=""
BUILD_TYPE="snapshot"
FAIL_ON_CRITICAL="false"

ARTEFACT_DIRECTORY=""
PATCHED_IMAGE_REPORT=""
UNPATCHED_IMAGE_REPORT=""
UNPATCHED_IMAGE_REPORT_TEMP=""

DOWNLOAD_CONTAINER_NAME=""

EXIT_STATUS=0
FAILED_LINE=""
FAILED_CMD=""


cleanup() {
    EXIT_STATUS=$?

    if [ "${EXIT_STATUS}" -eq 0 ]
    then
        echo "Build successful!"
    else
        echo "Build failed!"
        if [ -n "${FAILED_LINE}" ]
        then
            echo "    Line Number: ${FAILED_LINE}"
        fi
        if [ -n "${FAILED_CMD}" ]
        then
            echo "    Command:     ${FAILED_CMD}"
        fi
        echo "    Exit Status: ${EXIT_STATUS}"
    fi

    if [ -n "${IMAGE_TAG}" ] && [ -f "/tmp/${IMAGE_TAG}.amd64.tar" ]
    then
        rm -f "/tmp/${IMAGE_TAG}.amd64.tar"
    fi

    if [ -n "${PATCH_DIRECTORY_TEMP}" ] && [ -d "${PATCH_DIRECTORY_TEMP}" ]
    then
        rm -fr "${PATCH_DIRECTORY_TEMP}/"
    fi

    if [ -n "${UNPATCHED_IMAGE_REPORT_TEMP}" ] && [ -e "${UNPATCHED_IMAGE_REPORT_TEMP}" ]
    then
        rm -f "${UNPATCHED_IMAGE_REPORT_TEMP}"
    fi

    if [ -n "${DOWNLOAD_CONTAINER_NAME}" ]
    then
        echo -n "Removing container: ${DOWNLOAD_CONTAINER_NAME} "
        podman rm -f "${DOWNLOAD_CONTAINER_NAME}" >/dev/null 2>&1 || true
        echo "- Done"
    fi

    exit "${EXIT_STATUS}"
}


check_prerequisites() {
    local errors=0
    local tool

    for tool in podman trivy git
    do
        if ! command -v "${tool}" >/dev/null 2>&1
        then
            echo "ERROR: Unable to find required tool '${tool}' in PATH."
            errors=$((errors + 1))
        fi
    done

    if [ ! -s ./.github-auth ]
    then
        echo "ERROR: ./.github-auth is missing or empty (expected '<user>:<token>')."
        errors=$((errors + 1))
    elif ! grep -q ':' ./.github-auth
    then
        echo "ERROR: ./.github-auth does not contain a ':' (expected '<user>:<token>')."
        errors=$((errors + 1))
    fi

    if command -v podman >/dev/null 2>&1
    then
        if ! podman info >/dev/null 2>&1
        then
            echo "ERROR: 'podman info' failed. Is the podman machine running?"
            errors=$((errors + 1))
        fi
        if ! podman login --get-login docker.io >/dev/null 2>&1
        then
            echo "ERROR: You are logged out of docker.io. Run 'podman login docker.io'"
            errors=$((errors + 1))
        fi
    fi

    if [ "${errors}" -gt 0 ]
    then
        exit 1
    fi
}


check_build_type() {
    if [ -n "${BUILD_TYPE}" ]
    then
        BUILD_TYPE="$(tr '[:upper:]' '[:lower:]' <<<"${BUILD_TYPE}")"

        case "${BUILD_TYPE}" in
            release)
                if [ -n "${PATCH_DIRECTORY}" ]
                then
                    echo "The BUILD_TYPE is set to 'release', ignoring --patch-dir argument."
                fi
                PATCH_DIRECTORY="${PATCH_DIRECTORY_RELEASE}"
                ;;
            snapshot)
                ;;
            *)
                echo "ERROR: Unknown build type '${BUILD_TYPE}'."
                echo "If using --build-type, specify either 'snapshot' or 'release'"
                exit 1
                ;;
        esac
    else
        echo "ERROR: The build type is undefined."
        echo "If using --build-type, specify either 'snapshot' or 'release'"
        exit 1
    fi
}


check_patch_directory() {
    if [ -n "${PATCH_DIRECTORY}" ]
    then
        for patch_json in spark-jar-patch.json os-package-patch.json
        do
            if [ ! -f "${PATCH_DIRECTORY}/${patch_json}" ]
            then
                echo "ERROR: Unable to find the ${patch_json} file in ${PATCH_DIRECTORY}"
                exit 1
            fi
        done
    fi
}


get_version_information() {
    local version_file=""
    local version_number=""

    for version_item in CDM SPARK
    do
        version_file="${version_item}_VERSION"
        version_number="$(tr -d '[:space:]' < "./build/version-config/${version_file}")"

        if [[ "${version_number}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
        then
            printf -v "${version_item}_VERSION" '%s' "${version_number}"
        else
            echo "ERROR: Invalid version format in ./build/version-config/${version_file} file. The format must be x.y.z."
            exit 1
        fi
    done

    IMAGE_VERSION="$(tr -d '[:space:]' < ./build/version-config/IMAGE_VERSION)"

    if [[ ! "${IMAGE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    then
        echo "ERROR: Invalid image version format in ./build/version-config/IMAGE_VERSION file."
        echo "The IMAGE_VERSION format must be '<cdm-version>.<build-version>', where:"
        echo " - '<cdm-version>' is the CDM version in format x.y.z"
        echo " - '<build-version>' is a single number representing the build version"
        exit 1
    fi

    if [ "${IMAGE_VERSION%.*}" != "${CDM_VERSION}" ]
    then
        echo "ERROR: Invalid image version format in ./build/version-config/IMAGE_VERSION file. IMAGE_VERSION=${IMAGE_VERSION} and CDM_VERSION=${CDM_VERSION}"
        echo "The IMAGE_VERSION format must be '<cdm-version>.<build-version>', where:"
        echo " - '<cdm-version>' is the CDM version in format x.y.z"
        echo " - '<build-version>' is a single number representing the build version"
        exit 1
    fi
}


check_release_safeguards() {
    if [ "${BUILD_TYPE}" == "release" ]
    then
        local errors=0
        local expected_tag="v${IMAGE_VERSION}"
        local git_head_tag=""

        if [ -n "$(git status --porcelain --untracked-files=no)" ]
        then
            echo "ERROR: Release builds require a clean git working tree."
            git status --short --untracked-files=no
            errors=$((errors + 1))
        fi

        git_head_tag=$(git tag --points-at HEAD)
        if grep -qxF "${expected_tag}" <<<"${git_head_tag}"
        then
            echo "INFO: HEAD is tagged as ${expected_tag}."
        else
            echo "ERROR: HEAD needs to be tagged '${expected_tag}' for release. Tags on HEAD: [$(paste -sd, - <<<"${git_head_tag}")]"
            echo "The release tag format must be 'v<cdm-version>.<build-version>', where:"
            echo " - The version tag must be prefixed with a 'v'"
            echo " - '<cdm-version>' is the CDM version in format x.y.z"
            echo " - '<build-version>' is a single number representing the build version"
            errors=$((errors + 1))
        fi

        if [ -d "${ARTEFACT_DIRECTORY}" ] && [ -n "$(ls -A "${ARTEFACT_DIRECTORY}")" ]
        then
            echo "ERROR: ${ARTEFACT_DIRECTORY} already contains files from an earlier build."
            echo "       Move or remove it so stale reports are not mixed with this release."
            errors=$((errors + 1))
        fi

        # Remove any stale local manifest first; otherwise the inspect below
        # resolves locally instead of against the registry.
        podman manifest rm "${IMAGE_NAME}:${IMAGE_TAG}" >/dev/null 2>&1 || true

        local inspect_output=""
        local inspect_rc=0

        inspect_output="$(podman manifest inspect "${IMAGE_NAME}:${IMAGE_TAG}" 2>&1)" || inspect_rc=$?

        if [ "${inspect_rc}" -eq 0 ]
        then
            echo "ERROR: ${IMAGE_NAME}:${IMAGE_TAG} already exists in the registry."
            errors=$((errors + 1))
        elif ! grep -qi 'manifest unknown' <<<"${inspect_output}"
        then
            echo "ERROR: Unable to confirm that ${IMAGE_TAG} is unused in the registry:"
            echo "       ${inspect_output##*: }"
            errors=$((errors + 1))
        fi

        if [ "${errors}" -gt 0 ]
        then
            exit 1
        fi
    fi
}


set_image_tag() {
    case "${BUILD_TYPE}" in
        release)
            IMAGE_TAG="${IMAGE_VERSION}"
            ;;
        snapshot)
            IMAGE_TAG="${IMAGE_VERSION}-snapshot.$(git rev-parse --short HEAD).$(get_date_time '%Y%m%d%H%M%S')"
            ;;
        *)
            echo "ERROR: Unknown build type '${BUILD_TYPE}'."
            echo "If using --build-type, specify either 'snapshot' or 'release'"
            exit 1
            ;;
    esac
}


set_artefact_paths() {
    if [ -z "${IMAGE_TAG}" ]
    then
        echo "ERROR: IMAGE_TAG is undefined."
        exit 1
    fi

    UNPATCHED_IMAGE_REPORT="unpatched-image_trivy-report_${IMAGE_TAG}.amd64.json"
    PATCHED_IMAGE_REPORT="patched-image_trivy-report_${IMAGE_TAG}.amd64.json"

    ARTEFACT_DIRECTORY="./build-artefacts/${IMAGE_TAG}"
}


check_image() {
    local patch_report_file_path="$1"
    local fail_on_critical="${2:-false}"

    podman save \
    --format docker-archive \
    -o "/tmp/${IMAGE_TAG}.amd64.tar" \
    "${IMAGE_NAME}:${IMAGE_TAG}.amd64"

    trivy image \
        --input "/tmp/${IMAGE_TAG}.amd64.tar" \
        -f json \
        -o "${patch_report_file_path}"

    if [ "${fail_on_critical}" == "true" ]
    then
        echo ":: Checking for CRITICAL vulnerabilities with a fix available ::"
        if ! trivy image \
            --input "/tmp/${IMAGE_TAG}.amd64.tar" \
            --scanners vuln \
            --severity CRITICAL \
            --ignore-unfixed \
            --exit-code 1
        then
            echo "ERROR: The image contains CRITICAL vulnerabilities that have a fix available."
            echo "       See ${patch_report_file_path} for the full report."
            exit 1
        fi
    fi

    rm -f "/tmp/${IMAGE_TAG}.amd64.tar"
}


usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Build, scan, and push the Cassandra Data Migrator image.

By default the script builds an image, scans it with Trivy,
and rebuilds it with the generated patches applied.

Options:
  --patch-dir <patch-directory>
        Skips the initial build and Trivy scan, and builds the final image
        directly using the "spark-jar-patch.json" and "os-package-patch.json"
        patch files located in the <patch-directory>. Both files must exist
        together in the directory. All contents of the directory are placed
        in the final image.

  --build-type [ snapshot | release ]
        Specifies the build type; either "snapshot" or "release". Defaults
        to "snapshot" when unspecified. A "snapshot" build adds
        "-snapshot.<commit>.<timestamp>" to the image tag. A "release" build
        uses the patch files located in ./build/patch-config/release
        regardless of the value supplied to --patch-dir.

        A "release" build also requires all of the following; otherwise the
        script exits before building anything:
          - a clean git working tree (tracked files);
          - HEAD tagged "v<IMAGE_VERSION>", e.g. v6.2.0.1;
          - the image tag does not already exist in the registry;
          - an empty or non-existent ./build-artefacts/<image-tag> directory.

  --fail-on-critical
        Fail the build, before the image is pushed, when the patched image
        has CRITICAL vulnerabilities that have a fix available. The scan
        reports are still written to ./build-artefacts/<image-tag>. Findings
        can be suppressed with a .trivyignore file in the repository root.

  --help
        Show this help message and exit.

Examples:
  # Default mode — build, Trivy scan, patched rebuild:
  $(basename "$0")

  # Patch file mode — skip initial build and Trivy scan:
  $(basename "$0") --patch-dir ./build/patch-config/my-patches
EOF
}


get_date_time() {
    local fmt="${1:-%Y-%m-%dT%H:%M:%SZ}"

    case "$(uname -s)" in
        Darwin*) date -u -r "${DATE_TIME}" +"$fmt" ;;
        *)       date -u -d "@${DATE_TIME}" +"$fmt" ;;
    esac
}


while [[ $# -gt 0 ]]
do
    case "$1" in
        --patch-dir)
            if [ $# -lt 2 ]
            then
                echo "ERROR: No directory path specified for --patch-dir"
                echo "Run '$(basename "$0") --help' for usage information."
                exit 1
            fi
            PATCH_DIRECTORY="$2"
            shift 2
            ;;
        --build-type)
            if [ $# -lt 2 ]
            then
                echo "ERROR: No build type specified for --build-type"
                echo "Run '$(basename "$0") --help' for usage information."
                exit 1
            fi
            BUILD_TYPE="$2"
            shift 2
            ;;
        --fail-on-critical)
            FAIL_ON_CRITICAL="true"
            shift
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument '$1'"
            echo "Run '$(basename "$0") --help' for usage information."
            exit 1
            ;;
    esac
done

check_prerequisites

GIT_COMMIT="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]
then
    GIT_COMMIT="${GIT_COMMIT}-dirty"
fi

check_build_type
check_patch_directory

trap 'cleanup' EXIT

trap 'EXIT_STATUS=$?; FAILED_LINE="$LINENO"; FAILED_CMD="$BASH_COMMAND"; exit $EXIT_STATUS' ERR

trap 'EXIT_STATUS=130; exit 130' SIGINT
trap 'EXIT_STATUS=143; exit 143' SIGTERM

get_version_information
set_image_tag
set_artefact_paths
check_release_safeguards

echo "-------------------------------------------------------------------------"
echo "Build type:    ${BUILD_TYPE}"
echo "CDM version:   ${CDM_VERSION}"
echo "Spark version: ${SPARK_VERSION}"
echo "Image version: ${IMAGE_VERSION}"
echo "Image tag:     ${IMAGE_TAG}"
echo "-------------------------------------------------------------------------"

mkdir -p "${ARTEFACT_DIRECTORY}/"

if [ -n "${PATCH_DIRECTORY}" ]
then
    patch_directory_name=""

    if [ "${PATCH_DIRECTORY}" -ef "${PATCH_DIRECTORY_RELEASE}" ]
    then
        patch_directory_name="release"
    else
        patch_directory_name="${IMAGE_TAG}"

        if [ -e "./build/patch-config/${IMAGE_TAG}" ]
        then
            echo "ERROR: ./build/patch-config/${IMAGE_TAG} already exists; refusing to reuse it."
            exit 1
        fi

        PATCH_DIRECTORY_TEMP="./build/patch-config/${IMAGE_TAG}"
        mkdir -p "${PATCH_DIRECTORY_TEMP}/"
        echo "INFO: Copying files from ${PATCH_DIRECTORY} to ${PATCH_DIRECTORY_TEMP}"
        cp -av "${PATCH_DIRECTORY}/." "${PATCH_DIRECTORY_TEMP}/"
    fi

    echo "-------------------------------------------------------------------------"
    echo ":: Building image with user patches ::"
    podman build \
        --secret id=github_auth,src=.github-auth \
        --pull=always \
        --no-cache \
        --platform linux/amd64 \
        --label org.opencontainers.image.revision="${GIT_COMMIT}" \
        --label org.opencontainers.image.version="${IMAGE_VERSION}" \
        --label org.opencontainers.image.created="$(get_date_time)" \
        --build-arg CDM_VERSION_ARG="${CDM_VERSION}" \
        --build-arg SPARK_VERSION_ARG="${SPARK_VERSION}" \
        --build-arg TRIVY_REPORT_FILENAME_ARG="" \
        --build-arg PATCH_CONFIG_DIRECTORY_ARG="${patch_directory_name}" \
        --tag "${IMAGE_NAME}:${IMAGE_TAG}.amd64" \
        .
else
    echo ":: Building vanilla image for scanning ::"
    podman build \
        --secret id=github_auth,src=.github-auth \
        --pull=always \
        --no-cache \
        --platform linux/amd64 \
        --label org.opencontainers.image.revision="${GIT_COMMIT}" \
        --label org.opencontainers.image.version="${IMAGE_VERSION}" \
        --label org.opencontainers.image.created="$(get_date_time)" \
        --build-arg CDM_VERSION_ARG="${CDM_VERSION}" \
        --build-arg SPARK_VERSION_ARG="${SPARK_VERSION}" \
        --tag "${IMAGE_NAME}:${IMAGE_TAG}.amd64" \
        .

    echo "-------------------------------------------------------------------------"
    echo ":: Checking image ::"
    check_image "${ARTEFACT_DIRECTORY}/${UNPATCHED_IMAGE_REPORT}"

    UNPATCHED_IMAGE_REPORT_TEMP="./build/patch-reports/${UNPATCHED_IMAGE_REPORT}"
    cp "${ARTEFACT_DIRECTORY}/${UNPATCHED_IMAGE_REPORT}" "${UNPATCHED_IMAGE_REPORT_TEMP}"
    echo "-------------------------------------------------------------------------"
    echo ":: Rebuilding image with patches ::"
    podman build \
        --secret id=github_auth,src=.github-auth \
        --pull=never \
        --platform linux/amd64 \
        --label org.opencontainers.image.revision="${GIT_COMMIT}" \
        --label org.opencontainers.image.version="${IMAGE_VERSION}" \
        --label org.opencontainers.image.created="$(get_date_time)" \
        --build-arg CDM_VERSION_ARG="${CDM_VERSION}" \
        --build-arg SPARK_VERSION_ARG="${SPARK_VERSION}" \
        --build-arg TRIVY_REPORT_FILENAME_ARG="${UNPATCHED_IMAGE_REPORT}" \
        --build-arg PATCH_CONFIG_DIRECTORY_ARG="" \
        --tag "${IMAGE_NAME}:${IMAGE_TAG}.amd64" \
        .
fi

echo "-------------------------------------------------------------------------"
echo ":: Re-checking image ::"
check_image "${ARTEFACT_DIRECTORY}/${PATCHED_IMAGE_REPORT}" "${FAIL_ON_CRITICAL}"

echo "-------------------------------------------------------------------------"
echo ":: Downloading vulnerability patching reports ::"
DOWNLOAD_CONTAINER_NAME="cdm-downloader-$(tr -s '.' '_' <<< "${IMAGE_TAG}")"

podman create \
    --name "${DOWNLOAD_CONTAINER_NAME}" \
    "${IMAGE_NAME}:${IMAGE_TAG}.amd64" >/dev/null
podman cp \
    "${DOWNLOAD_CONTAINER_NAME}":/opt/cassandra-data-migrator/build-artefacts/. \
    "${ARTEFACT_DIRECTORY}/"
echo "-------------------------------------------------------------------------"
echo ":: Creating manifest ::"
podman manifest rm "${IMAGE_NAME}:${IMAGE_TAG}" >/dev/null 2>&1 || true
podman manifest create "${IMAGE_NAME}:${IMAGE_TAG}"
podman manifest add \
    "${IMAGE_NAME}:${IMAGE_TAG}" \
    "${IMAGE_NAME}:${IMAGE_TAG}.amd64"
echo "Pushing manifest to remote"
podman manifest push --all "${IMAGE_NAME}:${IMAGE_TAG}"

echo "-------------------------------------------------------------------------"
exit 0