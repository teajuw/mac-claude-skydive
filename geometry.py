"""Screenshot pixels <-> macOS points. No heavy imports: the approval hook loads this on every action."""

from __future__ import annotations

SHOT_LONG_EDGE = 1280  # docs: 1280-wide is the accuracy sweet spot for desktops


def shot_size(logical_w: float, logical_h: float) -> tuple[int, int]:
    scale = min(SHOT_LONG_EDGE / max(logical_w, logical_h), 1.0)
    return round(logical_w * scale), round(logical_h * scale)


def to_logical(x: float, y: float, logical_w: float, logical_h: float) -> tuple[float, float]:
    """Clamp a screenshot pixel to the screen and convert it to points."""
    shot_w, shot_h = shot_size(logical_w, logical_h)
    x = min(max(float(x), 0), shot_w - 1)
    y = min(max(float(y), 0), shot_h - 1)
    return x * logical_w / shot_w, y * logical_h / shot_h
