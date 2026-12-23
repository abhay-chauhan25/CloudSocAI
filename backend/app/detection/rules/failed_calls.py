"""Detection of bursts of failed API calls by one principal."""

from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta

from app.detection.base import Detector
from app.schemas.event import Event
from app.schemas.finding import Finding, Severity

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW = timedelta(minutes=5)

# Error codes AWS services use when IAM (or an SCP or resource policy) denies
# a call. EC2 prefixes its codes with "Client." in CloudTrail.
DENIAL_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
        "UnauthorizedAccess",
        "AuthorizationError",
        "AuthorizationErrorException",
    }
)


def is_denial(error_code: str | None) -> bool:
    """True for "you are not allowed", false for "that does not exist" and other errors.

    Only denials signal someone probing their permissions. "Not found" answers
    are routine: Terraform reading a bucket asks for every optional setting
    (CORS, lifecycle, replication, ...) and gets NoSuch... for each one unset.
    """
    return error_code is not None and (error_code in DENIAL_CODES or "AccessDenied" in error_code)


class FailedCallBurst(Detector):
    detector_id = "failed-call-burst"
    name = "Burst of failed API calls"
    description = (
        f"One principal had {DEFAULT_THRESHOLD} or more API calls denied (AccessDenied, "
        f"UnauthorizedOperation, ...) within {int(DEFAULT_WINDOW.total_seconds() // 60)} minutes."
    )
    rationale = (
        "Someone using stolen credentials usually does not know what they are allowed "
        "to do, so they probe many services and get denied repeatedly. A single denied "
        'call is normal, and so are "not found" errors, which are not counted. False '
        "positives: misconfigured scripts or deployments retrying a call they lack "
        "permission for (usually the same API over and over)."
    )
    severity = Severity.MEDIUM
    # Denials have many causes (discovery, brute force, broken automation), so no
    # single ATT&CK technique is justified for the burst itself.
    mitre = ()

    def __init__(
        self, threshold: int = DEFAULT_THRESHOLD, window: timedelta = DEFAULT_WINDOW
    ) -> None:
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        self.threshold = threshold
        self.window = window

    def detect(self, events: Sequence[Event]) -> list[Finding]:
        failures_by_principal: defaultdict[str, list[Event]] = defaultdict(list)
        for event in events:
            principal = event.principal_arn or event.principal
            # A failure with no identifiable actor cannot be attributed to a burst.
            if not event.success and is_denial(event.error_code) and principal is not None:
                failures_by_principal[principal].append(event)

        return [
            self._finding(burst)
            for failures in failures_by_principal.values()
            for burst in self._bursts(failures)
        ]

    def _bursts(self, failures: list[Event]) -> list[list[Event]]:
        """Merge every qualifying sliding window into maximal bursts.

        A window is any run of failures spanning at most ``self.window``. If it
        holds at least ``self.threshold`` failures it qualifies; overlapping
        qualifying windows belong to the same burst, so one continuous attack
        produces one finding rather than one per extra failure.
        """
        bursts: list[list[Event]] = []
        current: tuple[int, int] | None = None  # (first, last) index of the open burst
        left = 0
        for right, event in enumerate(failures):
            while event.timestamp - failures[left].timestamp > self.window:
                left += 1
            if right - left + 1 < self.threshold:
                continue
            if current is not None and left <= current[1]:
                current = (current[0], right)  # overlaps the current burst: extend it
            else:
                if current is not None:
                    bursts.append(failures[current[0] : current[1] + 1])
                current = (left, right)
        if current is not None:
            bursts.append(failures[current[0] : current[1] + 1])
        return bursts

    def _finding(self, burst: list[Event]) -> Finding:
        duration = burst[-1].timestamp - burst[0].timestamp
        services = sorted({e.service for e in burst})
        error_codes = sorted({e.error_code or "failure" for e in burst})
        reason = (
            f"{burst[0].principal!r} made {len(burst)} failed API calls in "
            f"{int(duration.total_seconds())} seconds (threshold: {self.threshold} within "
            f"{int(self.window.total_seconds())} seconds) across {len(services)} "
            f"service(s): {', '.join(services)}. Errors: {', '.join(error_codes)}."
        )
        return self.build_finding(burst, reason=reason)
