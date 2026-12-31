def test_imports():
    import antiartex

    assert isinstance(antiartex.__version__, str)
    assert antiartex.__version__ != ""
