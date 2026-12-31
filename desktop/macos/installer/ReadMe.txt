Keyspout Operator and Vault 2.0.0 for macOS 14+

This build uses local signatures. Apple has not notarized it. Verify the
download against its GitHub attestation before opening Keyspout.pkg.
Use a fresh Mac and a test vault. Keep any v1 installation separate.

1. Sign in as the intended Operator. Open Keyspout.pkg. Review and authorize
   the package. Quit any earlier installation first.
2. Follow the prompts in Terminal. If it does not open, run
   /Library/KeyspoutSetup/Setup.command
   from the Operator desktop. Approve the separate standard keyspout
   account only if you want to create it. The CLI asks for the new vault
   password twice. Keep it separate from the Mac administrator password.
3. Check that /usr/local/bin/ksp --version prints ksp 2.0.0.
   Setup checks the first automatic sweep. To repair a missing job, repeat
   step 2 with the matching apps and CLI. Setup keeps the vault and interval.
4. Open Keyspout Operator and Keyspout Vault in Applications.
   Check the account and vault ID before approving an agent.

For help visit https://bruj0.net/keyspout/docs/#desktop-setup
