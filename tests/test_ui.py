from ui import UI, UIX, pick_mode


def test_pick_mode() -> None:
    assert pick_mode("plain") == "plain"
    assert pick_mode("rich") == "rich"
    assert pick_mode("auto") in {"plain", "rich", "live"}


def test_ui_singleton() -> None:
    assert isinstance(UIX, UI)
    UIX.configure(mode="plain", quiet=True)
    assert UIX.quiet is True
    UIX.configure(mode="plain", quiet=False)
    assert UIX.quiet is False
