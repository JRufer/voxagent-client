# Signed approvals

The VoxCtrl apps send nothing to a Vox AI server until it proves, with an Intel TDX quote,
that it runs a build they trust. The builds each app was released with are compiled in
(`crates/voxagent-client/measurements.json`). Every later build is approved here, in
`current.txt`, so a server update needs no app update.

`current.txt` is a JSON list followed by an SSH signature over its exact text. Its history in
git is the public record of every approval.

What the apps do (`crates/voxagent-client/src/approvals.rs`; VoxCtrl Keys has the same rules
in Kotlin):

- They take the list from this repository's `main` branch, never from the server: at most
  twice a day, and at once when the server runs a build they don't know.
- They accept it only when a key in `crates/voxagent-client/approval_keys.txt` signed it. The
  keys are compiled in, so changing this repository or the server is not enough to add a
  build. A new key needs an app release.
- A list approves builds until its `expires`, at most 120 days after `issued`. Lists made
  with the tool last 90 days.
- A build in `withdrawn` is refused, even when compiled in, and even after the list expires.
- They keep the newest list they have seen and ignore any with a lower `serial`.
- If GitHub can't be reached, the compiled-in builds and the kept list still work. So
  somebody who blocks GitHub can delay a withdrawal, but cannot add a build.
- An approved build must still pass every other check: Intel's signatures, an up-to-date
  platform, and this session's key.

What this does not protect against: whoever holds the signing key and can push here can
approve a build that is not what it says. That would be visible in this file.

## Approve a server update

1. Get the compose hash of the new build **before** deploying it (`phala deploy ...
   --prepare-only`).
2. Draft the list, from the root of this repository:

   ```
   cargo run -p voxagent-client --example approvals -- approve "voxagent production (phala) <commit>" <compose hash>
   ```

   Keep the build that is running now, to go back to. If the machine image or size changed
   as well, correct the registers in `approvals/next.json`.
3. Sign it. This needs only OpenSSH and your key:

   ```
   approvals/sign.sh <private key file>
   ```

4. Commit `approvals/current.txt`, open a pull request and merge it once its check passes.
5. Check that the new list is being served, then wait 5 minutes: GitHub keeps files that long.

   ```
   curl https://raw.githubusercontent.com/JRufer/voxagent-client/main/approvals/current.txt
   ```

6. Deploy.

`withdraw <compose hash>` drafts a list that refuses a build, and `renew` one with a new end
date. Both need steps 3 and 4.

## Before a list runs out

The **Approvals** workflow runs weekly and fails when fewer than 45 days are left, which
GitHub emails to the owner. Run `renew` then. After the end date, apps that don't have the
running build compiled in stop connecting.

## The signing key

Keep it off GitHub and off the server, ideally on a security key:

```
ssh-keygen -t ed25519-sk -O application=ssh:voxagent-approvals -C voxagent-approvals -f ~/.ssh/voxagent-approvals
```

or in a file locked with a strong password:

```
ssh-keygen -t ed25519 -a 200 -C voxagent-approvals -f ~/.ssh/voxagent-approvals
```

The `.pub` line goes in `approval_keys.txt`, here and in VoxCtrl Keys. If the key is lost or
stolen, release both apps with a new one; a list signed by a removed key stops counting.
