"""Time-zone handling.

All event timestamps are stored in UTC. Working hours of an internal asset are
defined in the asset's local time zone, so every after-hours check converts the
UTC event time to that zone first.

Zone resolution order: the asset's own ``timezone`` field, then the
``IOC_NEXUS_TIMEZONE`` environment variable, then the computer's local zone.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone, tzinfo
from typing import Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def as_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime. Naive values are treated as UTC
    (Sysmon ``UtcTime`` and most SIEM exports are naive UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def resolve_timezone(name: str | None = None) -> tzinfo:
    for candidate in (name, os.getenv("IOC_NEXUS_TIMEZONE")):
        if candidate:
            try:
                return ZoneInfo(candidate)
            except (ZoneInfoNotFoundError, ValueError):
                continue
    return datetime.now().astimezone().tzinfo or timezone.utc


def local_hour(value: datetime, zone_name: str | None = None) -> int:
    return as_utc(value).astimezone(resolve_timezone(zone_name)).hour


def is_after_hours(
    value: datetime,
    work_hours: Mapping[str, int] | None,
    zone_name: str | None = None,
) -> bool:
    hours = work_hours or {}
    start = int(hours.get("start", 7))
    end = int(hours.get("end", 18))
    hour = local_hour(value, zone_name)
    return not (start <= hour < end)
