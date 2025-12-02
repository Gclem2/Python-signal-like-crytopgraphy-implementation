import pytest
from app.crypto.primitives import hmac_sha256
from app.crypto.chain_key import ChainKey  # replace 'your_module' with the module containing ChainKey

def test_chainkey_message_sequence():
    key = b'\x10' * 32
    ck = ChainKey(key)

    # Simulate sending/receiving 3 messages in the chain
    sequence = []
    for i in range(3):
        mk = ck.message_key()
        sequence.append((ck.counter, ck.key, mk))
        ck = ck.next_chain_key()

    # Check that counters increment
    assert [c[0] for c in sequence] == [0, 1, 2]

    # Check that keys change each step
    keys = [c[1] for c in sequence]
    assert keys[0] != keys[1] != keys[2]

    # Check that message keys are derived correctly
    for counter, ck_key, mk in sequence:
        expected_mk = hmac_sha256(ck_key, b'\x01')
        assert mk == expected_mk
