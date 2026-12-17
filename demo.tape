# Record a crisp demo GIF for README.md and social posts:
#   brew install vhs
#   vhs demo.tape
#
# Then embed in README.md with:
#   ![x402-leash offline demo](./assets/demo.gif)

Output assets/demo.gif

Require node

Set Shell "bash"
Set FontSize 16
Set Width 1120
Set Height 640
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms
Set Framerate 30

Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

Sleep 500ms
Type "# Offline x402 v2 payment demo (no wallet funds required)"
Enter
Sleep 400ms
Type "npx x402-leash demo"
Enter
Sleep 6s
