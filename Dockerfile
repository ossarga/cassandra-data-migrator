ARG CDM_VERSION_ARG=""
ARG SPARK_VERSION_ARG=""

ARG TRIVY_REPORT_FILENAME_ARG=""
ARG PATCH_CONFIG_DIRECTORY_ARG=""


# --- Stage 1: Download Spark and Cassandra Data Migrator ---
FROM debian:trixie-slim AS download-binaries

ARG CDM_VERSION_ARG
ARG SPARK_VERSION_ARG

RUN if ! printf '%s' "${CDM_VERSION_ARG}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then \
        echo "Error: CDM_VERSION_ARG must be in the format x.y.z (got '${CDM_VERSION_ARG}'); aborting build!" && \
        exit 1; \
    fi && \
    if ! printf '%s' "${SPARK_VERSION_ARG}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then \
        echo "Error: SPARK_VERSION_ARG must be in the format x.y.z (got '${SPARK_VERSION_ARG}'); aborting build!" && \
        exit 1; \
    fi

ENV CDM_VERSION=${CDM_VERSION_ARG}
ENV SPARK_VERSION=${SPARK_VERSION_ARG}

# Fail on HTTP errors, retry transient failures, time out stalled connections, HTTPS with TLS 1.2+ only (including redirects).
ENV CURL_OPTS="--fail --silent --show-error --location --retry 3 --connect-timeout 30 --proto =https --proto-redir =https --tlsv1.2"

WORKDIR /download

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

# Use --secret id=github_auth,src=<github-credentials-file> to pass credentials to curl.
RUN --mount=type=secret,id=github_auth \
    mkdir -p ./cassandra-data-migrator-bin && \
    printf 'user = "%s"\n' "$(cat /run/secrets/github_auth)" | \
    curl --config - ${CURL_OPTS} \
        -o "cassandra-data-migrator-${CDM_VERSION}.jar" \
        "https://maven.pkg.github.com/datastax/cassandra-data-migrator/datastax/cdm/cassandra-data-migrator/${CDM_VERSION}/cassandra-data-migrator-${CDM_VERSION}.jar" && \
    test "$(stat -c%s cassandra-data-migrator-${CDM_VERSION}.jar)" -gt 10000000 && \
    curl ${CURL_OPTS} -O "https://raw.githubusercontent.com/datastax/cassandra-data-migrator/${CDM_VERSION}/src/resources/cdm.properties" && \
    curl ${CURL_OPTS} -O "https://raw.githubusercontent.com/datastax/cassandra-data-migrator/${CDM_VERSION}/src/resources/cdm-detailed.properties" && \
    mv cassandra-data-migrator-${CDM_VERSION}.jar cdm.properties cdm-detailed.properties ./cassandra-data-migrator-bin

COPY ./build/spark-package ./

# dlcdn.apache.org only hosts current releases, so archive.apache.org is used as the fallback.
RUN SPARK_PACKAGE=spark-${SPARK_VERSION}-bin-hadoop3 && \
    if [ -f "./${SPARK_PACKAGE}.tgz" ]; then \
        echo "Using supplied ${SPARK_PACKAGE}.tgz; skipping download and checksum verification"; \
    else \
        for base in "https://dlcdn.apache.org/spark" "https://archive.apache.org/dist/spark"; do \
            echo "Downloading ${base}/spark-${SPARK_VERSION}/${SPARK_PACKAGE}.tgz"; \
            if curl ${CURL_OPTS} -o "${SPARK_PACKAGE}.tgz" "${base}/spark-${SPARK_VERSION}/${SPARK_PACKAGE}.tgz" && \
               curl ${CURL_OPTS} -o "${SPARK_PACKAGE}.tgz.sha512" "${base}/spark-${SPARK_VERSION}/${SPARK_PACKAGE}.tgz.sha512" && \
               EXPECTED_SHA512="$(tr -d ' \n' < "${SPARK_PACKAGE}.tgz.sha512" | grep -oiE '[0-9a-f]{128}' | head -n 1)" && \
               echo "${EXPECTED_SHA512}  ${SPARK_PACKAGE}.tgz" | sha512sum -c -; then \
                rm -f "${SPARK_PACKAGE}.tgz.sha512"; \
                break; \
            fi; \
            rm -f "${SPARK_PACKAGE}.tgz" "${SPARK_PACKAGE}.tgz.sha512"; \
        done; \
        if [ ! -f "./${SPARK_PACKAGE}.tgz" ]; then \
            echo "Error: Unable to download and verify ${SPARK_PACKAGE}.tgz; aborting build!" && \
            exit 1; \
        fi; \
    fi

# Remove the examples, Python, R and sample data directories; they are unnecessary when running CDM and only add size.
RUN SPARK_PACKAGE=spark-${SPARK_VERSION}-bin-hadoop3 && \
    tar -xzf ./${SPARK_PACKAGE}.tgz && \
    mv ./${SPARK_PACKAGE} ./spark-package && \
    rm ./${SPARK_PACKAGE}.tgz && \
    rm -rf ./spark-package/examples ./spark-package/python ./spark-package/R ./spark-package/data ./spark-package/yarn


# --- Stage 2: Update Dependencies ---
FROM python:3.12-slim-trixie AS update-packages

ARG TRIVY_REPORT_FILENAME_ARG
ARG PATCH_CONFIG_DIRECTORY_ARG

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /update

COPY --from=download-binaries /download/spark-package ./spark-package
COPY ./build-tools ./build-tools
COPY ./build/patch-reports ./patch-reports
COPY ./build/patch-config ./patch-config

RUN PATCHING_SKIPPED_MSG="No image report or patch JSON files supplied; skipping image patching" && \
    if [ -n "${TRIVY_REPORT_FILENAME_ARG}" ] && [ -n "${PATCH_CONFIG_DIRECTORY_ARG}" ]; then \
        echo "Error: Set only one of TRIVY_REPORT_FILENAME_ARG or PATCH_CONFIG_DIRECTORY_ARG; aborting build!" && \
        exit 1; \
    fi && \
    mkdir ./build-artefacts && \
    if [ -z "${TRIVY_REPORT_FILENAME_ARG}" ] && [ -z "${PATCH_CONFIG_DIRECTORY_ARG}" ]; then \
        echo "${PATCHING_SKIPPED_MSG}"; \
        echo "${PATCHING_SKIPPED_MSG}" > ./build-artefacts/spark-jar-remediation.txt && \
        echo "${PATCHING_SKIPPED_MSG}" > ./build-artefacts/os-package-remediation.txt; \
    else \
        if [ -n "${TRIVY_REPORT_FILENAME_ARG}" ]; then \
            if [ -f "./patch-reports/${TRIVY_REPORT_FILENAME_ARG}" ]; then \
                ./build-tools/parse-vulnerabilities.py \
                ./patch-reports/${TRIVY_REPORT_FILENAME_ARG} \
                ./build-artefacts/spark-jar-patch.json \
                ./build-artefacts/spark-jar-remediation.txt \
                ./build-artefacts/os-package-patch.json \
                ./build-artefacts/os-package-remediation.txt \
                --resolve-direct \
                --resolve-indirect \
                --skip-prefixes spark- cassandra-data-migrator; \
            else \
                echo "Error: Unable to find image report ${TRIVY_REPORT_FILENAME_ARG}; aborting build!" && \
                exit 1; \
            fi \
        elif [ -n "${PATCH_CONFIG_DIRECTORY_ARG}" ]; then \
            if [ -f "./patch-config/${PATCH_CONFIG_DIRECTORY_ARG}/spark-jar-patch.json" ]; then \
                if [ -f "./patch-config/${PATCH_CONFIG_DIRECTORY_ARG}/os-package-patch.json" ]; then \
                    cp -a "./patch-config/${PATCH_CONFIG_DIRECTORY_ARG}/." "./build-artefacts/"; \
                else \
                    echo "Error: Unable to find os-package-patch.json file in ${PATCH_CONFIG_DIRECTORY_ARG} directory; aborting build!" && \
                    exit 1; \
                fi \
            else \
                echo "Error: Unable to find spark-jar-patch.json file in ${PATCH_CONFIG_DIRECTORY_ARG} directory; aborting build!" && \
                exit 1; \
            fi \
        fi && \
        echo "--- spark-jar-patch.json ---" && \
        cat ./build-artefacts/spark-jar-patch.json && \
        echo && \
        echo "--- os-package-patch.json ---" && \
        cat ./build-artefacts/os-package-patch.json && \
        echo && \
        ./build-tools/update-jar-dependencies.py ./build-artefacts/spark-jar-patch.json ./spark-package/jars && \
        ./build-tools/update-os-packages.py ./build-artefacts/os-package-patch.json ./build-artefacts/os-package-updates.sh; \
    fi


# --- Stage 3: Install Spark and Cassandra Data Migrator ---
FROM eclipse-temurin:17-jre-alpine AS cdm-final

ARG CDM_VERSION_ARG
ARG SPARK_VERSION_ARG

LABEL org.opencontainers.image.title="Cassandra Data Migrator" \
      org.opencontainers.image.description="Cassandra Data Migrator ${CDM_VERSION_ARG} and Apache Spark ${SPARK_VERSION_ARG}, run by a container orchestrator." \
      org.opencontainers.image.source="https://github.com/ossarga/cassandra-data-migrator" \
      com.datastax.cdm.version="${CDM_VERSION_ARG}" \
      org.apache.spark.version="${SPARK_VERSION_ARG}"

# Install Spark
ENV SPARK_HOME=/opt/spark
ENV SPARK_VERSION=${SPARK_VERSION_ARG}

WORKDIR ${SPARK_HOME}

COPY --from=update-packages /update/spark-package ./

ENV PATH="${SPARK_HOME}/bin:${PATH}"

# Install Cassandra Data Migrator
ENV CDM_HOME=/opt/cassandra-data-migrator
ENV CDM_VERSION=${CDM_VERSION_ARG}

WORKDIR ${CDM_HOME}

COPY --from=download-binaries /download/cassandra-data-migrator-bin ./

ENV CDM_JAR=/opt/cassandra-data-migrator/cassandra-data-migrator.jar \
    CDM_PROPERTIES=/opt/cassandra-data-migrator/cdm.properties \
    CDM_DETAILED_PROPERTIES=/opt/cassandra-data-migrator/cdm-detailed.properties

ENV CDM_PROPERTIES_FILE=$CDM_DETAILED_PROPERTIES

# Set up logging
COPY log4j.properties log4j.xml ./

ENV CDM_LOG_DIR=/var/log/cassandra-data-migrator/ \
    CDM_VM_LOGGING_LEVEL=WARN \
    CDM_LOG4J_PROPERTIES=/opt/cassandra-data-migrator/log4j.properties \
    CDM_LOG4J_XML=/opt/cassandra-data-migrator/log4j.xml

ENV CDM_LOG4J_CONFIGURATION=$CDM_LOG4J_PROPERTIES

# Spark environment variables
ENV CDM_DRIVER_MEMORY=25G \
    CDM_EXECUTOR_MEMORY=25G

ENV CDM_EXECUTION_MODE=auto \
    CDM_JOB_NAME=migrate \
    CDM_CREDENTIALS_TARGET_JSON="" \
    CDM_CREDENTIALS_ORIGIN_JSON="" \
    CMD_SSL_STORE_SETTINGS_JSON=""

# Install entrypoint and dependencies

COPY --chmod=755 entrypoint.sh spark-submit-cdm /usr/local/bin/
# build-artefacts/ content varies depending on what was supplied to the update-packages stage:
#   Neither a Trivy report nor a patch config directory: only placeholder remediation .txt files; os-package-updates.sh is absent.
#   Trivy report (TRIVY_REPORT_FILENAME_ARG): patch JSONs, remediation reports, and os-package-updates.sh.
#   Patch config directory (PATCH_CONFIG_DIRECTORY_ARG): the directory's files (the patch JSONs) and os-package-updates.sh; no remediation reports.
COPY --from=update-packages /update/build-artefacts ./build-artefacts

# Application code stays owned by root to prevent the runtime user modifying it.
# Only the log directory, home directory and the four configuration files that the entrypoint edits in place from
# environment variables are writable by the runtime user.
RUN apk add --no-cache bash jq && \
    if [ -f ./build-artefacts/os-package-updates.sh ]; then \
        chmod 755 ./build-artefacts/os-package-updates.sh && \
        ./build-artefacts/os-package-updates.sh; \
    fi && \
    java -version && \
    bash --version && \
    jq --version && \
    ln -s cassandra-data-migrator-${CDM_VERSION}.jar cassandra-data-migrator.jar && \
    addgroup -S -g 10001 cdm && \
    adduser -S -u 10001 -G cdm -h /home/cdm -s /sbin/nologin cdm && \
    mkdir -p /var/log/cassandra-data-migrator && \
    chown cdm:cdm /var/log/cassandra-data-migrator \
        ./cdm.properties ./cdm-detailed.properties ./log4j.properties ./log4j.xml

USER 10001:10001

ENTRYPOINT ["entrypoint.sh"]
CMD []