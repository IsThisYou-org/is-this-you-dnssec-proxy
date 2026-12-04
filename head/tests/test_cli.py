from ity.cli import main
from tests.conftest import serveable


def test_status_and_early_refusal(store, capsys):
    serveable(store)
    assert main(["--db", store.path, "status", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "ZSK: steady" in out
    assert "next: zsk start" in out
    assert "KSK: steady" in out

    assert main(["--db", store.path, "zsk", "start", "example.com"]) == 0
    code = main(["--db", store.path, "zsk", "switch", "example.com"])
    assert code == 2
    err = capsys.readouterr().err
    assert "earliest safe time" in err
    assert "--force" in err

    assert main(["--db", store.path, "zsk", "switch", "example.com", "--force"]) == 0
    assert main(["--db", store.path, "status", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "ZSK: switched" in out
    assert "next: zsk finish" in out


def test_ds_output(store, capsys):
    serveable(store)
    assert main(["--db", store.path, "ds", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "example.com. IN DS " in out
    assert "algorithm 14" in out
    assert " 14 2 " in out
    assert " 14 4 " in out
    assert out.index(" 14 2 ") < out.index(" 14 4 ")


def test_ksk_ds_lines_name_the_new_key(store, capsys):
    serveable(store)
    assert main(["--db", store.path, "ksk", "start", "example.com"]) == 0
    capsys.readouterr()
    assert main(["--db", store.path, "ds", "example.com"]) == 0
    out = capsys.readouterr().out
    assert out.count("IN DS") == 4
    assert "add these DS records at the parent" in out
    assert "keep the previous DS records" in out
