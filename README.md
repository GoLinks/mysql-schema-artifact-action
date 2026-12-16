# MySQL Schema Artifact Action

This action is used to create a SQL Dump file with no exteraneous data except the raw table structures
This can be used to check if a stage and production database have the same schemas before merging code.

```
inputs:
  hostname: The host name to connect to the database
  username: The username to connect to the database
  password: The password to connect to the database
  database: The name of the database to dump
  file: The name of the file that will be dumped, and used as the artifact.
  ssl-ca: Path to the PEM CA bundle that signed the database server's TLS certificate.
```

The connection uses `--ssl-mode=VERIFY_IDENTITY`: the server must offer TLS, its certificate must chain to `ssl-ca`,
and the certificate must name `hostname`. `ssl-ca` may only be omitted when `hostname` is `localhost`, `127.0.0.1` or `::1`.

## Example

```yaml
# This is a basic workflow to help you get started with Actions

name: Check Databases

# Controls when the workflow will run
on:
  # Triggers the workflow on push or pull request events but only for the main branch
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

  # Allows you to run this workflow manually from the Actions tab
  workflow_dispatch:

# A workflow run is made up of one or more jobs that can run sequentially or in parallel
jobs:
  # This workflow contains a single job called "build"
  build:
    # The type of runner that the job will run on
    runs-on: macos-latest

    # Steps represent a sequence of tasks that will be executed as part of the job
    steps:
      # Checks-out your repository under $GITHUB_WORKSPACE, so your job can access it
      - uses: actions/checkout@v2
      
      - name: Install MySQL 5.7
        shell: bash
        run: |
          brew install mysql
          brew install mysql@5.7
          brew unlink mysql && brew link mysql@5.7
          echo 'export PATH="/usr/local/opt/mysql@5.7/bin:$PATH"' >> /Users/runner/.bash_profile
          bash
          mysql --version
          mysqldump --version
      # Runs a single command using the runners shell
      - name: Check MySQL schemas
        uses: ./
        with: 
          file: db.sql
          hostname: ${{ secrets.HOSTNAME }}
          username: ${{ secrets.USERNAME }}
          password: ${{ secrets.PASSWORD }}
          database: ${{ secrets.DATABASE }}
          ssl-ca: ./db-ca.pem  # CA that signed the database server's certificate
      - uses: actions/upload-artifact@v2
        with:
          name: db.sql
          path: ./db.sql
```
