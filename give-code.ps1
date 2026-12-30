# Usage: .\give-code.ps1 <username>
#
# A short alias for "node scripts/get-login-code.js <username>" -- run
# it from the project's root folder (the same folder this file is in).
param(
  [Parameter(Mandatory = $true)]
  [string]$Username
)
 
node scripts/get-login-code.js $Username