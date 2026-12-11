# Demo public keys

These four files are **throwaway demo keys** so the project compiles out of the box. Their private halves were
discarded when they were generated, so nothing can ever be signed for them: an agent built with them will refuse
every command and every update.

For a real deployment, create your own keys with the signer (`logdrift-signer new everyday <usb folder> keys`,
then `backup`, `lastditch`) and the uninstall key, and rebuild the agent and Console. Never commit private keys.
