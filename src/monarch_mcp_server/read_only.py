"""Opt in read only mode.

Set ``MONARCH_MCP_READ_ONLY`` to a truthy value and the mutating tools are
never registered, so they do not appear in the tool list and cannot be called
at all. This is stronger than relying on client side approval prompts: a tool
that is not registered cannot be invoked by a model that was talked into it by
a merchant name or memo it read back, which is the threat the README's
approval section is about.

Read only is off by default. Enabling it is a deliberate choice, so existing
setups keep working exactly as before.
"""

import logging
import os
from typing import Any, Callable, FrozenSet, TypeVar

logger = logging.getLogger(__name__)

ENV_VAR = "MONARCH_MCP_READ_ONLY"
HIDE_SESSION_ENV_VAR = "MONARCH_MCP_HIDE_SESSION_TOOLS"

_TRUTHY = frozenset({"1", "true", "t", "yes", "y", "on"})

# Tools that log in, replace or delete the stored Monarch session. Read only
# mode hides them along with every other write; HIDE_SESSION_ENV_VAR hides just
# these, for a remote deployment that should still be able to edit data.
SESSION_TOOLS: FrozenSet[str] = frozenset(
    {
        "monarch_login",
        "monarch_login_with_token",
        "monarch_logout",
    }
)

# Every registered tool that writes. Listed explicitly rather than matched by
# name prefix: this is a security control, and a tool silently failing to be
# recognised as mutating would defeat the whole point.
MUTATING_TOOLS: FrozenSet[str] = frozenset(
    {
        # Transactions
        "create_transaction",
        "update_transaction",
        "delete_transaction",
        "categorize_transaction",
        "update_transaction_notes",
        "mark_transaction_reviewed",
        "bulk_categorize_transactions",
        "bulk_update_transactions",
        "split_transaction",
        "set_business_entity",
        "upload_account_balance_history",
        # Tags
        "set_transaction_tags",
        "add_transaction_tag",
        "create_transaction_tag",
        # Rules
        "create_transaction_rule",
        "update_transaction_rule",
        "delete_transaction_rule",
        "reorder_transaction_rule",
        # Categories and budgets
        "create_transaction_category",
        "create_transaction_category_group",
        "update_transaction_category_group",
        "update_category",
        "set_budget_amount",
        "set_flexible_budget",
        "update_flex_rollover_settings",
        # Goals
        "update_savings_goal",
        "set_goal_contribution",
        # Merchants
        "update_merchant",
        "merge_merchants",
        "review_recurring_stream",
        # Session mutation. Logging out or replacing the stored session is a
        # change to durable state, and a read only deployment should not be
        # able to do it either.
        *SESSION_TOOLS,
        # Accounts
        "update_account",
        # Side effecting: posts a refresh request to the institutions.
        "refresh_accounts",
    }
)

F = TypeVar("F", bound=Callable[..., Any])


def is_read_only() -> bool:
    """Whether read only mode is enabled for this process."""
    return os.environ.get(ENV_VAR, "").strip().lower() in _TRUTHY


def hide_session_tools() -> bool:
    """Whether only the login and logout tools are hidden for this process."""
    return os.environ.get(HIDE_SESSION_ENV_VAR, "").strip().lower() in _TRUTHY


def blocked_tools() -> FrozenSet[str]:
    """The tool names that must not be registered, given the environment.

    Read only wins: it already includes the session tools.
    """
    if is_read_only():
        return MUTATING_TOOLS
    if hide_session_tools():
        return SESSION_TOOLS
    return frozenset()


def install(mcp: Any) -> None:
    """Make ``mcp.tool()`` skip blocked tools (see ``blocked_tools``).

    Wrapping registration is what keeps this change small: every tool module
    already registers through ``@mcp.tool()``, so nothing else has to know
    about read only mode, and the decorated function is still returned so the
    re-exports in ``server.py`` keep working.
    """
    blocked = blocked_tools()
    if not blocked:
        return

    original_tool = mcp.tool

    def guarded_tool(*args: Any, **kwargs: Any) -> Callable[[F], F]:
        register = original_tool(*args, **kwargs)

        def decorator(fn: F) -> F:
            # FastMCP.tool() takes `name` as its first positional parameter, so
            # @mcp.tool("some_name") must be honoured too. Comparing only
            # fn.__name__ would let a renamed mutating tool through the gate.
            positional = args[0] if args and isinstance(args[0], str) else None
            name = positional or kwargs.get("name") or getattr(fn, "__name__", "")
            if name in blocked:
                logger.info("Not registering %s (%s)", name, _mode_name())
                return fn
            return register(fn)

        return decorator

    mcp.tool = guarded_tool  # type: ignore[method-assign]
    if blocked is MUTATING_TOOLS:
        logger.warning(
            "%s is set: %d mutating tools will not be registered",
            ENV_VAR,
            len(MUTATING_TOOLS),
        )
    else:
        logger.warning(
            "%s is set: %d session tools will not be registered",
            HIDE_SESSION_ENV_VAR,
            len(SESSION_TOOLS),
        )


def _mode_name() -> str:
    return "read only mode" if is_read_only() else "session tools hidden"
