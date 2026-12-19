import os

# Synthetic comment false positive (not executed)
# DOC_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"

PROD_KEY = "AKIAIOSFODNN7EXAMPLE"
LOW_ENTROPY_PLACEHOLDER = "AKIAAAAAAAAAAAAAAAAA"


def execute_cmd(user_cmd):
    return os.system(user_cmd)


def eval_expr(expr):
    return eval(expr)
