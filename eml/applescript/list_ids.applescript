on run argv
    set acctName to item 1 of argv
    set mboxName to item 2 of argv
    set fromSecondsAgo to (item 3 of argv) as integer
    set toSecondsAgo to (item 4 of argv) as integer

    set fromCutoff to (current date) - fromSecondsAgo
    set toCutoff to (current date) - toSecondsAgo

    tell application "Mail"
        set targetBox to mailbox mboxName of account acctName
        set matchedMsgs to (messages of targetBox whose date received ≥ fromCutoff and date received ≤ toCutoff)
        set idList to {}
        repeat with m in matchedMsgs
            set end of idList to (id of m) as string
        end repeat
    end tell

    set AppleScript's text item delimiters to ","
    set idText to idList as string
    set AppleScript's text item delimiters to ""
    return idText
end run
