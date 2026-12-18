# Runbook: leaked access key

1. **Identify** the key (`AKIA...`) and its owner: `aws iam list-users` then `aws iam list-access-keys --user-name <user>`.
2. **Contain**: deactivate, do not delete yet (you need it for the investigation).

   ```bash
   aws iam update-access-key --user-name <user> --access-key-id <AKIA...> --status Inactive
   ```

3. **Scope the damage**: CloudTrail `lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<AKIA...>`; check regions you do not use (an attacker's first call is usually `DescribeRegions` / `GetCallerIdentity`).
4. **Clean the shell**: `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY` in any session where it was exported.
5. **Replace**: prefer a role / OIDC federation. If a key is unavoidable, create a new one, store it in Secrets Manager, then delete the old one.
6. **Review**: attach a deny-all inline policy to the user if compromise is suspected, and check for new users, roles, access keys and policies created in the window.

## Drill captured in this repo

| Step | Evidence |
|---|---|
| Export the leaked key pair into a shell | ![export](../screenshots/04-exported-leaked-key-placeholders.png) |
| Attacker-style enumeration with it | ![regions](../screenshots/03-describe-regions-with-leaked-credentials.png) |
| Containment: unset variables | ![unset](../screenshots/05-unset-credentials.png) |
