"""Tiny helper for the benign example skill."""


def summarize(high: int, low: int, rain_expected: bool) -> str:
    rain = "rain expected" if rain_expected else "no rain expected"
    return f"High {high}, low {low}, {rain}."
