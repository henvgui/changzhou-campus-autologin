from .models import Environment, Mode, Operator


def infer_environment(
    requested: Mode, operator: Operator, *, carrier_control: bool | None = None
) -> Environment:
    """carrier_control must come from a verified school adapter, not an SSID guess.

    None means no evidence, not an absent selector. False is reserved for an adapter
    that has positively identified a known ordinary-campus authentication page.
    """
    if requested == Mode.CAMPUS:
        return Environment(Mode.CAMPUS, Operator.UNKNOWN, "manual")
    mode = requested
    reason = "manual"
    if requested == Mode.AUTO:
        if carrier_control is None:
            return Environment(Mode.AUTO, operator, "insufficient_evidence", True)
        mode = Mode.DORM if carrier_control else Mode.CAMPUS
        reason = "verified_portal"
    if mode == Mode.CAMPUS:
        return Environment(mode, Operator.UNKNOWN, reason)
    return Environment(mode, operator, reason, operator == Operator.UNKNOWN)
