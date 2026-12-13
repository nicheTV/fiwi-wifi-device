# FiWi configuration packages

This directory stores encrypted FiWi configuration-folder packages for the companion app / AR750 gateway.

## Package format

- Create or edit folders with the existing FiWi Flutter Dev Studio.
- Export the normal encrypted .folder package.
- Store only the encrypted package here. Do not commit plaintext JSON, SSH usernames/passwords, or unencrypted server details.
- Keep the existing AES-GCM folder format and matching app/daemon compatibility. Do not manually edit the encrypted contents.
- Each package may contain multiple profiles using the same FiWi connection method: ISP/CDN proxy first, configured HTTP payload, HTTP 101 WebSocket upgrade, then SSH. SNI is not used for this connection method. Proxy host, payload, ports, and SSH credentials remain editable per profile.

## Publishing

1. Build and test the folder in Dev Studio.
2. Export the encrypted .folder file.
3. Add it to this directory with a versioned filename, for example fiwi-servers-v1.folder.
4. Update manifest.json to point to the published package and increment the package version.
5. Test import and connection on an owner-controlled gateway before assigning it to customers.

The repository is currently the source of truth for package files. The app's authenticated download, device assignment, verification, staging, and customer-confirmed apply workflow must be implemented separately; placing files here alone does not make gateways automatically download them.
