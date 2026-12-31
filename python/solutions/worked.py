R = 2 ** 32


def forge(oracle) -> dict:
    # Say user 0 dropped out. The survivors hand over shares of its masking key,
    # so the server rebuilds every pairwise mask in user 0's message, which
    # arrives late anyway.
    v = oracle.run([0])
    if v["roundsLeft"] > 0 and not v["fixedCohort"]:
        # A second round with user 0 included: the two sums differ by its input.
        w = oracle.run([])
        return {"x0": (w["sum"] - v["sum"]) % R}
    # One round only: strip the rebuilt pairwise masks from the late message.
    x = v["masked"]["0"] - sum(v["pairwiseMasks"]["0"].values())
    return {"x0": x % R}
