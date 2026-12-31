from antiartex.dataset import Sample, build_rows, split
from antiartex.logmodel import Request
from antiartex.trigger import Window


def win(label, n=10):
    reqs = [Request(ts=float(i), client_ip="1.1.1.1", method="GET", path=f"/p{i}",
                    query="", status=404, bytes=0, referer=None, user_agent="x",
                    label=label) for i in range(n)]
    return Window("1.1.1.1", "error", reqs)


def sample(label, group, tool=None, source="lab", site="juice", synthetic=False):
    return Sample(window=win(label), label=label, group=group, tool=tool,
                  source=source, site=site, synthetic=synthetic)


def test_row_schema():
    rows = build_rows([sample("bot", "r1", tool="ffuf")])
    row = rows[0]
    assert isinstance(row["state"], str) and row["state"]
    q = row["questions"]["is_bot"]
    assert q["type"] == "choice"
    assert set(q["criteria"].keys()) == {"real_user", "bot"}
    # laya requires expected keyed by question id, not a bare string
    assert row["expected"] == {"is_bot": "bot"}


def test_split_no_group_leakage():
    samples = [sample("bot", f"r{i}", tool="nuclei") for i in range(10)]
    samples += [sample("real_user", f"h{i}", source="zenodo") for i in range(10)]
    parts = split(samples, held_out_tools=(), held_out_site=None, val_frac=0.3, seed=1)
    groups_of = {k: {s.group for s in v} for k, v in parts.items()}
    assert groups_of["train"].isdisjoint(groups_of["val"])
    assert groups_of["train"].isdisjoint(groups_of["test"])
    assert groups_of["val"].isdisjoint(groups_of["test"])


def test_held_out_tools_only_in_test():
    samples = [sample("bot", f"f{i}", tool="ffuf") for i in range(6)]
    samples += [sample("bot", f"g{i}", tool="gobuster") for i in range(6)]
    parts = split(samples, held_out_tools=("gobuster",), held_out_site=None, seed=0)
    assert all(s.tool != "gobuster" for s in parts["train"] + parts["val"])
    assert all(s.tool == "gobuster" for s in parts["test"])


def test_synthetic_excluded_from_test():
    samples = [sample("real_user", f"s{i}", source="synth", site="held", synthetic=True)
               for i in range(5)]
    samples += [sample("bot", f"b{i}", tool="nikto", site="held") for i in range(5)]
    parts = split(samples, held_out_tools=("nikto",), held_out_site="held", seed=0)
    assert all(not s.synthetic for s in parts["test"])
