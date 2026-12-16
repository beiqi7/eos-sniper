# Template unit file — recommended to generate automatically via:
#   python3 sniper.py install-service --enable --start
# Or replace __WORKDIR__, __PYTHON__, __REPO_DIR__, and __USER__ manually.

[Unit]
Description=EOS Cloud VM Sniper & Auto-Provisioner
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=__USER__
WorkingDirectory=__WORKDIR__
Environment=EOS_SNIPER_HOME=__WORKDIR__
Environment=XDG_CONFIG_HOME=__WORKDIR__/eosctl-config
Environment=EOS_NO_TELEMETRY=1
EnvironmentFile=-__WORKDIR__/credentials.env
ExecStart=__PYTHON__ __REPO_DIR__/sniper.py --workdir __WORKDIR__ run
Restart=on-failure
RestartSec=15
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
