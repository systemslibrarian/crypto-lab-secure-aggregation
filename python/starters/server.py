R = 2 ** 32


def forge(oracle) -> dict:
    # One round in which the server says nobody dropped out.
    v = oracle.run([])
    # v["masked"][u]: user u's masked input (mod 2^32), for all eight users.
    # v["pairwiseMasks"][u][w]: the mask u added for its pair with w — only for
    #   users you claimed dropped, rebuilt from the survivors' shares.
    # v["selfMasks"][u]: u's self mask, rebuilt — only for users you did not claim dropped.
    # v["sum"]: the sum of the inputs of the users you did not claim dropped.
    # v["roundsLeft"], v["fixedCohort"], v["selfMasked"]: the exercise's rules.
    # TODO: name user 0's input. This guesses the average.
    return {"x0": v["sum"] // 8}
