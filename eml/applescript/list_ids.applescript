on run argv
    set acctName to item 1 of argv
    set mboxName to item 2 of argv

    tell application "Mail"
        set targetBox to mailbox mboxName of account acctName
        set allMsgs to every message of targetBox
        set idList to {}
        repeat with m in allMsgs
            set end of idList to (id of m) as string
        end repeat
    end tell

    set AppleScript's text item delimiters to ","
    set idText to idList as string
    set AppleScript's text item delimiters to ""
    return idText
end run
