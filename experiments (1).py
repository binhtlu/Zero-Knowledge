"""
experiments.py
==============
Test scenarios and benchmarks for the ZKP anonymous authentication system.

Run:  python experiments.py

Produces:
  - Correctness tests (honest prover is accepted).
  - Security tests   (impersonator / replay / tampering are rejected).
  - Zero-knowledge demonstration (simulated transcripts verify).
  - Performance benchmarks (timings + proof size).
"""

import statistics
import time

import zkp_auth as zk


def section(title: str) -> None:
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


# ---------------------------------------------------------------------------
# Scenario 1 -- Correctness
# ---------------------------------------------------------------------------
def test_correctness() -> None:
    section("SCENARIO 1  Correctness  (honest user must be accepted)")

    alice = zk.keygen()

    ok_i = zk.run_interactive_session(alice, alice.public)
    print(f"  Interactive   : honest user accepted        -> {ok_i}")
    assert ok_i

    proof = zk.prove_noninteractive(alice, context=b"login-2026")
    ok_ni = zk.verify_noninteractive(alice.public, proof, context=b"login-2026")
    print(f"  Non-interactive: honest user accepted        -> {ok_ni}")
    assert ok_ni


# ---------------------------------------------------------------------------
# Scenario 2 -- Soundness / impersonation resistance
# ---------------------------------------------------------------------------
def test_impersonation() -> None:
    section("SCENARIO 2  Soundness  (attacker without the secret key)")

    alice = zk.keygen()
    mallory = zk.keygen()   # attacker has her own keys, not Alice's secret

    # Mallory tries to authenticate AS Alice using her own (wrong) secret.
    forged = zk.prove_noninteractive(mallory, context=b"login-2026")
    accepted = zk.verify_noninteractive(alice.public, forged,
                                        context=b"login-2026")
    print(f"  Impersonation with wrong secret accepted?    -> {accepted}")
    assert accepted is False

    # Mallory guesses a response at random in an interactive session.
    prover = zk.InteractiveProver(mallory)
    verifier = zk.InteractiveVerifier(alice.public)
    t = prover.commit()
    _ = verifier.challenge()
    import secrets
    forged_s = secrets.randbelow(zk.Q)
    accepted2 = verifier.verify(t, forged_s)
    print(f"  Random-response forgery accepted?            -> {accepted2}")
    assert accepted2 is False


# ---------------------------------------------------------------------------
# Scenario 3 -- Replay resistance (context binding)
# ---------------------------------------------------------------------------
def test_replay() -> None:
    section("SCENARIO 3  Replay resistance  (context / nonce binding)")

    alice = zk.keygen()

    # A proof generated for session A is replayed against session B.
    proof_a = zk.prove_noninteractive(alice, context=b"session-AAA")
    replay_ok = zk.verify_noninteractive(alice.public, proof_a,
                                         context=b"session-BBB")
    print(f"  Proof from session A accepted in session B?  -> {replay_ok}")
    assert replay_ok is False

    same_ok = zk.verify_noninteractive(alice.public, proof_a,
                                       context=b"session-AAA")
    print(f"  Same proof accepted in its own session?      -> {same_ok}")
    assert same_ok


# ---------------------------------------------------------------------------
# Scenario 4 -- Tamper resistance
# ---------------------------------------------------------------------------
def test_tampering() -> None:
    section("SCENARIO 4  Tamper resistance  (modified proof fields)")

    alice = zk.keygen()
    proof = zk.prove_noninteractive(alice, context=b"login")

    bad_resp = zk.NIProof(proof.commitment, proof.challenge,
                          (proof.response + 1) % zk.Q)
    bad_comm = zk.NIProof((proof.commitment + 1) % zk.P, proof.challenge,
                          proof.response)
    bad_chal = zk.NIProof(proof.commitment, (proof.challenge + 1) % zk.Q,
                          proof.response)

    r1 = zk.verify_noninteractive(alice.public, bad_resp, context=b"login")
    r2 = zk.verify_noninteractive(alice.public, bad_comm, context=b"login")
    r3 = zk.verify_noninteractive(alice.public, bad_chal, context=b"login")
    print(f"  Tampered response accepted?                  -> {r1}")
    print(f"  Tampered commitment accepted?                -> {r2}")
    print(f"  Tampered challenge accepted?                 -> {r3}")
    assert not (r1 or r2 or r3)


# ---------------------------------------------------------------------------
# Scenario 5 -- Zero-knowledge demonstration (simulator)
# ---------------------------------------------------------------------------
def test_zero_knowledge() -> None:
    section("SCENARIO 5  Zero-knowledge  (simulated transcripts verify)")

    alice = zk.keygen()
    passed = 0
    trials = 1000
    for _ in range(trials):
        t, c, s = zk.simulate_transcript(alice.public)
        lhs = pow(zk.G, s, zk.P)
        rhs = (t * pow(alice.public, c, zk.P)) % zk.P
        if lhs == rhs:
            passed += 1
    print(f"  Simulated transcripts (no secret) verifying: {passed}/{trials}")
    print("  -> A transcript indistinguishable from a real one can be")
    print("     produced without x; therefore real transcripts leak no x.")
    assert passed == trials


# ---------------------------------------------------------------------------
# Scenario 6 -- Performance benchmark
# ---------------------------------------------------------------------------
def benchmark(trials: int = 200) -> None:
    section(f"SCENARIO 6  Performance  (mean over {trials} runs)")

    alice = zk.keygen()

    def timed(fn) -> float:
        samples = []
        for _ in range(trials):
            t0 = time.perf_counter()
            fn()
            samples.append((time.perf_counter() - t0) * 1000)  # ms
        return statistics.mean(samples)

    t_keygen = timed(zk.keygen)
    t_prove = timed(lambda: zk.prove_noninteractive(alice, context=b"x"))

    sample_proof = zk.prove_noninteractive(alice, context=b"x")
    t_verify = timed(lambda: zk.verify_noninteractive(
        alice.public, sample_proof, context=b"x"))
    t_session = timed(lambda: zk.run_interactive_session(alice, alice.public))

    proof_bytes = (
        (sample_proof.commitment.bit_length() + 7) // 8
        + (sample_proof.challenge.bit_length() + 7) // 8
        + (sample_proof.response.bit_length() + 7) // 8
    )

    print(f"  Key generation                : {t_keygen:8.3f} ms")
    print(f"  Proof generation (NI)         : {t_prove:8.3f} ms")
    print(f"  Proof verification (NI)       : {t_verify:8.3f} ms")
    print(f"  Full interactive session      : {t_session:8.3f} ms")
    print(f"  Non-interactive proof size    : {proof_bytes:8d} bytes")
    print(f"  Group modulus size            : {zk.P.bit_length():8d} bits")


if __name__ == "__main__":
    test_correctness()
    test_impersonation()
    test_replay()
    test_tampering()
    test_zero_knowledge()
    benchmark()
    section("ALL SCENARIOS PASSED")
