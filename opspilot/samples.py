"""The bundled sample logs.

All samples are synthetic. They let anyone try the app without having a log
file at hand, and each one has a saved run that can be replayed without an
LLM call (see ``opspilot/replay.py``).
"""

from typing import NamedTuple

from opspilot.config import PROJECT_ROOT

SAMPLES_DIR = PROJECT_ROOT / "samples"


class Sample(NamedTuple):
    """One bundled sample log."""

    key: str
    title: str
    description: str
    filename: str


SAMPLES: tuple[Sample, ...] = (
    Sample(
        key="integration_platform",
        title="Integration platform outage",
        description=(
            "MuleSoft/CloudHub style: SFTP key exchange failure, PKIX certificate error, "
            "Salesforce partial load, connection pool exhaustion and OutOfMemoryError restarts."
        ),
        filename="integration_platform.log",
    ),
    Sample(
        key="kubernetes_nginx",
        title="Kubernetes and nginx incident",
        description="CrashLoopBackOff, spikes of HTTP 502 and node disk pressure.",
        filename="kubernetes_nginx.log",
    ),
    Sample(
        key="healthy_with_warnings",
        title="Mostly healthy system",
        description="Warnings only. Shows the path without critical issues or approval.",
        filename="healthy_with_warnings.log",
    ),
)


def get_sample(key: str) -> Sample:
    """Return the sample with this key.

    Raises:
        KeyError: no bundled sample has this key.
    """
    for sample in SAMPLES:
        if sample.key == key:
            return sample
    raise KeyError(key)


def load_sample_text(sample: Sample) -> str:
    """Read the sample log from the ``samples`` folder."""
    return (SAMPLES_DIR / sample.filename).read_text(encoding="utf-8")
