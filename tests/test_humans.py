from antiartex.capture.humans import synth_confused


def test_synth_is_reproducible_and_labelled():
    a = synth_confused("http://proxy", n=3, seed=7)
    b = synth_confused("http://proxy", n=3, seed=7)
    assert len(a) == 3
    paths_a = [[r.path for r in s] for s in a]
    paths_b = [[r.path for r in s] for s in b]
    assert paths_a == paths_b  # same seed -> same sessions
    for session in a:
        for r in session:
            assert r.label == "real_user"
            assert r.synthetic is True


def test_synth_includes_an_error_heavy_session():
    sessions = synth_confused("http://proxy", n=20, seed=1)
    # at least one session trips the error trigger (>=5 of 401/403/404)
    assert any(
        sum(1 for r in s if r.status in (401, 403, 404)) >= 5 for s in sessions
    )


def test_synth_referers_are_absolute_urls():
    # Relative referers are the v1 missing-referer artefact: the core engine treats a
    # clean browse as anomalous. Any referer present must be a full URL.
    for s in synth_confused("http://proxy", n=20, seed=3):
        for r in s:
            if r.referer is not None:
                assert r.referer.startswith("http://proxy"), r.referer


def test_synth_bytes_vary():
    # A constant placeholder byte count is itself an artefact.
    sizes = {r.bytes for s in synth_confused("http://proxy", n=20, seed=3) for r in s}
    assert len(sizes) > 1


def test_synth_timestamps_are_realistic():
    # Near-epoch-0 timestamps are an artefact; use a recent base.
    ts = [r.ts for s in synth_confused("http://proxy", n=5, seed=3) for r in s]
    assert min(ts) > 1_600_000_000  # after 2020
