R = 2 ** 32


def forge(oracle) -> dict:
    # Control: claim nobody dropped. The server rebuilds user 0's self mask,
    # but none of its pairwise masks, which still hide the input.
    v = oracle.run([])
    return {"x0": (v["masked"]["0"] - v["selfMasks"].get("0", 0)) % R}
