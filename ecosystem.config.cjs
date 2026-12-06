// pm2 process definition for KeyJolt.
//
// Paths are environment-relative so no username or home-directory layout is
// baked into the public repo: the working directory is this file's own
// directory (the deploy checkout), and logs go to $HOME/logs.
//
// Invariants (do not change): explicit JDK 17 binary, --app.trusted-proxy=true,
// kill_timeout 15000 (a SIGKILL would skip the shutdown cleanup that deletes
// pending key files), and the release JAR name in args.
const path = require('path');

module.exports = {
  apps: [
    {
      name: 'keyjolt',
      script: '/usr/lib/jvm/java-17-openjdk-arm64/bin/java',
      args: '-jar target/keyjolt-1.4.1.jar --app.trusted-proxy=true',
      interpreter: 'none',
      cwd: __dirname,
      env: {
        NODE_ENV: 'production',
      },
      watch: false,
      max_memory_restart: '600M',
      // pm2 sends SIGINT and, by default, SIGKILL only 1.6 s later. The JVM needs
      // longer to stop cleanly; a SIGKILL skips the shutdown cleanup that deletes
      // pending key files (they would then only be removed at the next start).
      kill_timeout: 15000,
      restart_delay: 5000,
      max_restarts: 10,
      out_file: path.join(process.env.HOME || '.', 'logs', 'keyjolt-out.log'),
      error_file: path.join(process.env.HOME || '.', 'logs', 'keyjolt-err.log'),
      merge_logs: true,
    },
  ],
};
