on run argv
    set acctName to item 1 of argv
    set mboxName to item 2 of argv
    set targetId to (item 3 of argv) as integer

    tell application "Mail"
        set targetBox to mailbox mboxName of account acctName
        set matchedMsgs to (messages of targetBox whose id is targetId)
        set m to item 1 of matchedMsgs
        set s to (source of m) as string
    end tell

    return s
end run
