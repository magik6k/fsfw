#!/bin/sh
# Scripted stand-in for the human, used as FSFW_PROMPT_CMD by the test suite.
# Logs each question, then answers with the first choice that starts with
# $PICK (or equals it exactly when EXACT=1). No match means no answer.
choices=$(cat)
{
	echo "Q: $FSFW_PROMPT"
	[ -n "$FSFW_PROMPT_DETAIL" ] && echo "$FSFW_PROMPT_DETAIL" | sed 's/^/   | /'
} >>"$FSFW_TEST_LOG"
if [ "$EXACT" = 1 ]; then
	echo "$choices" | grep -m1 -x -F -- "$PICK"
else
	echo "$choices" | grep -m1 -- "^${PICK:-deny}"
fi
