# K8s-FACT container image.
#
# Multi-stage so the runtime image carries only what it needs to run, not the
# build toolchain. A smaller runtime image is a smaller attack surface, which
# matters more than usual here: the collector has cluster-wide read access to
# evidence, so it is a target, and every package in the image is a potential way
# in. The runtime stage is distroless and runs as a non-root user with a
# read-only root filesystem (enforced by the Deployment securityContext).

FROM python:3.12-slim AS build

WORKDIR /build
COPY pyproject.toml ./
COPY src ./src

# Install into a prefix we can copy wholesale into the runtime stage. --no-cache
# keeps the layer small; the wheel cache is not needed at runtime.
RUN pip install --no-cache-dir --prefix=/install . waitress

# ---- runtime ---------------------------------------------------------------

FROM gcr.io/distroless/python3-debian12:nonroot

# Copy the installed packages and the console script.
COPY --from=build /install /usr/local

# The distroless nonroot image runs as uid 65532, matching the Deployment.
USER 65532:65532

# Evidence is written to a mounted volume, not the image; the root filesystem is
# read-only at runtime.
ENV K8SFACT_CONFIG=/etc/k8sfact/config.yaml \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8080

# distroless has no shell, so the entrypoint is the Python module directly.
ENTRYPOINT ["python", "-m", "k8sfact.cli"]
CMD ["serve"]
