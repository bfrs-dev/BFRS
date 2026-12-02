import json
import os
import pytest
from bfrs.tools.disk_image_checkpoint import BLOCK, Journal, identity, distinct_paths


def ident(size=BLOCK+3):
    return {"size": size, "validate": False}


def test_resume(tmp_path):
    p = tmp_path / 'scan.sqlite'
    j = Journal(p, ident())
    j.append(0, BLOCK, [{'offset': 512}])
    j.close()
    j = Journal(p, ident())
    assert j.offset == BLOCK
    j.append(BLOCK, BLOCK+3, [{'offset': BLOCK}])
    out = tmp_path/'r.jsonl'
    j.export(out)
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    assert [r['offset'] for r in rows[1:-1]] == [512, BLOCK]
    assert rows[-1]['hits'] == 2
    j.close()


def test_atomic_rollback(tmp_path):
    j = Journal(tmp_path/'c', ident())
    def bad():
        yield {'offset': 0}
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        j.append(0, BLOCK, bad())
    assert j.offset == 0
    assert j.db.execute('SELECT count(*) FROM findings').fetchone()[0] == 0
    j.close()


def test_mismatch(tmp_path):
    p = tmp_path/'c'
    Journal(p, ident()).close()
    with pytest.raises(ValueError, match='identity mismatch'):
        Journal(p, ident(8))


def test_stale_writer(tmp_path):
    p = tmp_path/'c'
    j = Journal(p, ident())
    k = Journal(p, ident())
    j.append(0, BLOCK, [])
    with pytest.raises(ValueError, match='advanced'):
        k.append(0, BLOCK, [])
    j.close(); k.close()


def test_export_guard(tmp_path):
    j = Journal(tmp_path/'c', ident(2))
    out = tmp_path/'r'
    with pytest.raises(ValueError):
        j.export(out)
    j.append(0, 2, [])
    out.write_text('keep')
    with pytest.raises(FileExistsError):
        j.export(out)
    assert out.read_text() == 'keep'
    j.close()


def test_samefile_guard(tmp_path):
    p = tmp_path/'source'; p.write_bytes(b'abc')
    q = tmp_path/'alias'; os.link(p,q)
    with pytest.raises(ValueError):
        distinct_paths(p,q)


def test_identity_changes(tmp_path):
    p = tmp_path/'source'; p.write_bytes(b'abc')
    a = identity(p, False)
    assert identity(p, True) != a
    p.write_bytes(b'abd')
    assert identity(p, False) != a


def test_invalid_boundary(tmp_path):
    j = Journal(tmp_path/'c', ident())
    with pytest.raises(ValueError):
        j.append(0, 5, [])
    j.close()
