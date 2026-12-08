import pytest

from scripts import pins

OLD, NEW = "a" * 40, "b" * 40
RECIPE = f"""package:
  name: trivy
  version: "0.77.0"
  epoch: 1
vars:
  commit: {OLD}
environment:
  contents:
    packages:
      - busybox=1.0-r0
      - go-1.27=1.27.4-r0
"""


def indexes(go27="1.27.4-r0", busybox="1.0-r0"):
    index = pins.parse_index(
        f"P:go-1.27\nV:1.27.4-r0\n\nP:go-1.27\nV:{go27}\n\nP:go-1.28\nV:1.28.0-r0\n\nP:busybox\nV:{busybox}\n")
    return [index, index]


def test_nothing_changes_for_the_same_release_and_go():
    assert pins.update(RECIPE, "0.77.0", OLD, "go-1.27", indexes(busybox="1.1-r0")) == RECIPE


def test_new_go_raises_the_epoch():
    new = pins.update(RECIPE, "0.77.0", OLD, "go-1.27", indexes(go27="1.27.10-r0"))
    assert "  epoch: 2\n" in new and "go-1.27=1.27.10-r0" in new and OLD in new


def test_new_release_moves_everything():
    new = pins.update(RECIPE, "0.78.0", NEW, "go-1.28", indexes(busybox="1.1-r0"))
    for part in ('version: "0.78.0"', "  epoch: 0\n", NEW, "go-1.28=1.28.0-r0", "busybox=1.1-r0"):
        assert part in new
    assert OLD not in new and "go-1.27" not in new


def test_moved_tag_and_older_release_are_refused():
    with pytest.raises(ValueError, match="moved"):
        pins.update(RECIPE, "0.77.0", NEW, "go-1.27", indexes())
    with pytest.raises(ValueError, match="older"):
        pins.update(RECIPE, "0.76.0", NEW, "go-1.27", indexes())


def test_package_has_to_exist_on_every_architecture():
    with pytest.raises(ValueError, match="no go-1.28"):
        pins.newest_package("go-1.28", [{"go-1.28": {"1.28.0-r0"}}, {}])


def test_tag_commit_prefers_the_peeled_tag():
    assert pins.tag_commit(f"{OLD}\trefs/tags/v1.0.0\n{NEW}\trefs/tags/v1.0.0^{{}}\n", "v1.0.0") == NEW
    assert pins.tag_commit(f"{OLD}\trefs/tags/v1.0.0\n", "v1.0.0") == OLD


def test_go_package():
    assert pins.go_package("module x\n\ngo 1.27.0\n") == "go-1.27"
