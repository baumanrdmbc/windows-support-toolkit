# Docker engine reachable; image build fails

**Customer symptom.** An Ubuntu WSL 2 session could reach the Docker Desktop Linux engine by invoking the Windows Docker executable directly. Building the app stopped before the first image layer downloaded.

**Two observations narrowed it down.** The engine query returned `Server: linux`. The build then reported that `docker-credential-desktop` could not be found on the Windows process's PATH. An earlier invocation of the bare `docker` command had resolved to a broken Snap installation. These were separate failures.

**Change tested.** A temporary launcher invoked the working Windows Docker executable with its installed credential-helper directory on the Windows process's PATH. The same launcher was then used for the container drill.

**Verification.** The Python app image built, PostgreSQL and HAProxy images pulled, and the local drill ran. It recorded 10 sampled requests, zero failures and a 9.51-second exercise interval. Compose removed the lab containers and network.

**Ticket handoff.** On this workstation the engine was reachable. The failing operation was the image pull during build. Record the executable and its credential-helper lookup when escalating a recurrence. The temporary launcher demonstrated a working configuration; a permanent workstation installation change was outside this exercise.
