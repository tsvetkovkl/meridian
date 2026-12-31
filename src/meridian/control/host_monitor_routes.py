"""Internal first-enrollment route for a standalone relay's host monitor."""

import re

from pydantic import Field

from meridian.control.models import EnrollmentGrant
from meridian.control.ui_routes import UiRequest
from meridian.core.models import CoreModel


class HostMonitorEnrollmentRequest(CoreModel):
    revision: int = Field(ge=1)


def grant_host_monitor_enrollment(request: UiRequest, match: re.Match[str]) -> EnrollmentGrant:
    body = HostMonitorEnrollmentRequest.model_validate_json(request.read_body())
    return request.ui.service.grant_host_monitor_enrollment(match["node_id"], body.revision)
