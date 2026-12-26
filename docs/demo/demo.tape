# Regenerate from the repository root, after `cargo build --release`:
#   vhs docs/demo/demo.tape
Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set Padding 20
Set Framerate 12
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Hide
Type "bash docs/demo/demo-env.sh"
Enter
Sleep 9s
Type "clear"
Enter
Sleep 500ms
Show

Type "netlens processes --sort-by activity"
Sleep 500ms
Enter
Sleep 4s

Type "netlens diagnose --topic connectivity --process sync-agent | head -n 17"
Sleep 500ms
Enter
Sleep 6s

Type "netlens tui"
Sleep 500ms
Enter
Sleep 4s
Type "2"
Sleep 2s
Down
Sleep 800ms
Down
Sleep 800ms
Enter
Sleep 4s
Escape
Sleep 500ms
Type "3"
Sleep 500ms
Type "g"
Sleep 4s
Type "q"
Sleep 1s
