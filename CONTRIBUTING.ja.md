# PolicyApprovalGateへのコントリビューション

[English](CONTRIBUTING.md) | [日本語](CONTRIBUTING.ja.md)

コントリビューションに関心をお寄せいただき、ありがとうございます。プロジェクト全体で情報を共有できるよう、Issue、Pull Request、commit messageは英語で記載してください。

セキュリティ上の影響があるbypassを公開Issueで報告しないでください。再現手順を共有する前に「[セキュリティ問題の報告](#セキュリティ問題の報告)」を確認してください。

## 開発環境の準備

PolicyApprovalGateには[`go.mod`](go.mod)で指定されたGo 1.27以降が必要です。CIは1.27系の最新パッチリリースを使用します。リポジトリをcloneし、checkoutを確認します。

```bash
go mod download
go build ./...
go test ./...
```

このプロジェクトでは`golangci-lint`を使用します。[CI設定](.github/workflows/ci.yml)と互換性のあるバージョンをinstallするか、任意の分離されたtool環境で同じバージョンを実行してください。

## Pull Requestを作成する前の確認

次のローカル検証をすべて実行します。

```bash
gofmt -w .
go mod tidy -diff
go vet ./...
go test -race ./...
golangci-lint run ./...
go tool govulncheck ./...
go build ./...
```

`gofmt -w .`はファイルを変更するため、commit前に差分を確認してください。挙動を変更する場合は、対象を絞ったテストを追加または更新します。利用者向けの挙動や文書を変更する場合は、`README.md`と`README.ja.md`の意味を同期してください。

### Windowsでの注意事項

- `.gitattributes`でLF改行を指定しています。古いcheckoutでは、format checkの前に`git add --renormalize .`が必要な場合があります。
- `go test -race`にはCGOと対応するC compilerが必要です。ローカルのWindows環境にcompilerがない場合は`go test ./...`を実行し、race testはLinux CIの結果を確認してください。
- Windows Defender Application Controlにより、`internal/gitpush`のテストで使う一時実行ファイルがblockされる場合があります。
- symlinkを作成するテストには、WindowsのDeveloper Modeまたは管理者権限が必要な場合があります。
- PowerShell 5.1対応スクリプトはASCIIだけで記述してください。BOMなしUTF-8が古いcode pageで解釈される場合があります。
- テストでプラットフォーム固有の引用符を決め打ちしないでください。意図する性質を検証するか、OS依存の判定を分離して両方の分岐をテストできるようにします。

## CommitとPull Request

Commit subjectには[Conventional Commits](https://www.conventionalcommits.org/)を使用します。例: `fix: reject an escaped destructive command`、`docs: clarify Windows test requirements`

1つのPull Requestでは1つの問題に集中してください。提出前に次を確認します。

1. 関連Issueへlinkするか、Issueが不要な理由を説明する。
2. 変更前後の挙動を説明する。
3. 修正にはregression test、新しい挙動にはunit testを追加する。
4. 上記の検証を実行し、ローカルで実行できなかった項目を報告する。
5. 公開される挙動を変更した場合は、両READMEと設定例を更新する。

メンテナーは最初にscopeとsecurityへの影響を確認し、その後に実装、テスト、cross-platformの挙動、ドキュメントをレビューします。レビュー対応は追加commitで行い、merge時にsquashする場合があります。

## ルールの提案

Pull Requestを作成する前にrule proposal用のIssue Formを使用してください。denyまたはaskルールの提案には次の情報が必要です。

- 対象となる正確なコマンドまたはコマンド群と、その危険性
- 提案する正規表現またはmatching方法
- 対象方言（POSIX shell、PowerShell、または両方）
- 一致すべきpositive test
- 誤検知する可能性があり、一致してはいけない現実的な安全なコマンド

誤検知例がない提案は未完成です。security上の性質を満たす最も限定的なルールを優先してください。見た目が似ているコマンドまで検出するためだけに、ルールを広げないでください。

## セキュリティ問題の報告

bypassに実際のsecurity上の影響がある場合は、[SECURITY.md](SECURITY.md)に従い、GitHub Security Advisoryから非公開で報告してください。bypassコマンド、機微なパス、認証情報、exploitの詳細をIssueで公開しないでください。機微情報に該当するか判断に迷う場合も、非公開経路を使用してください。

公開bypass formは、安全に公開できる機微ではないclassification gapだけを対象とします。

## Fuzz seedの追加

Fuzz targetは`FuzzParseDoesNotPanic`、`FuzzClassifyDoesNotPanic`、`FuzzCheckDoesNotPanic`です。短く読みやすいregression inputは、最も近いtargetへ`f.Add(...)`のseedとして追加します。特定の判定を維持する必要がある場合は、名前付きunit testも追加してください。

`go test -fuzz`が生成したcorpus fileは、対象packageの`testdata/fuzz/<FuzzTarget>/`に配置します。最小化済みで機微情報を含まないinputだけを残し、次のコマンドで確認してください。

```bash
go test ./internal/shellparse -run=FuzzParseDoesNotPanic
go test ./internal/pathpolicy -run=FuzzClassifyDoesNotPanic
go test ./internal/gitpush -run=FuzzCheckDoesNotPanic
```

認証情報、非公開パス、レビューしていない本番コマンドをcorpusへ追加しないでください。

## リリース

この節はメンテナー向けです。通常のコントリビューションで、ここに書いた作業を行う必要はありません。

依存関係の更新はDependabotが週1回PRを作成します。PRのたびにはリリースせず、次の基準でタグを付けます。

- bypassの修正やセキュリティ修正は、ほかの変更を待たずにリリースします。
- 機能追加、不具合修正、Goモジュールの更新は、ある程度たまった時点でまとめてリリースします。
- 配布物に影響しないCIや文書だけの変更では、リリースしません。release workflowのビルド条件（Goのセットアップ、ビルドフラグ、対象OS・アーキテクチャ）の変更は配布物に影響するため、リリースの対象です。

1.0.0より前は、バージョンを次のように上げます。

- patch: 依存関係の更新、挙動や互換性を変えないビルド条件の変更、文書化された挙動に戻す不具合修正。不具合修正には、bypassや誤検知の修正のように判定結果が変わる場合も含みます。
- minor: 機能追加、組み込みルールや既定値の変更のように意図して判定結果を変える変更、設定の互換性に影響する変更。

`v*`タグをpushすると、[release workflow](.github/workflows/release.yml)がLinuxで検証したうえで全OS・アーキテクチャ向けの配布物をクロスビルドし、GitHub Releaseのdraftを作成します。macOSとWindowsでのテストはrelease workflowでは行いません。

タグを付ける前に、次を確認します。タグはpushした時点で`go install …@latest`から取得できるようになり、Go module proxyに取り込まれたバージョンは取り消せません。問題があった場合は新しいタグで差し替えます。

1. 対象commitに対する[CI](.github/workflows/ci.yml)が、Ubuntu、macOS、Windowsのすべてで成功している。
2. フックの登録、入力、判定に関わる変更（シェル解析の`mvdan.cc/sh`、YAMLライブラリ、Goのバージョンを含む）がある場合は、[実ホストでのスモークテスト](#実ホストでのスモークテスト)を行い、日英READMEの確認日とバージョンを更新した。
3. 前回のリリース以降にマージしたPRにラベルが付いている。自動生成のrelease notesは、draft作成時点のラベルで[分類](.github/release.yml)されます。

draftの作成後は、次の順で公開します。

1. `gh release download vX.Y.Z`でdraftのassetを取得する（draftのassetは公開URLからは取得できません）。6個のアーカイブがすべて`SHA256SUMS`と一致し、それぞれバイナリが1つだけ入っていること、手元で実行できるバイナリの`policygate version`がタグを表示することを確認する。
2. release notesを確認し、pre-releaseにはせず手動で公開する。既定のinstallerは`/releases/latest`から取得するため、公開するまでinstaller経由では配布されません。
3. 公開後、macOSまたはLinuxで`scripts/verify-install.sh vX.Y.Z <前回のタグ>`を、Windowsで`powershell -ExecutionPolicy Bypass -File scripts\verify-install.ps1 -Tag vX.Y.Z -PinnedTag <前回のタグ>`を実行する。このcheckoutのinstallerを一時的なホームディレクトリで2回実行し、バージョン指定なしで今回のタグが、前回のタグを指定するとそのタグがインストールされることを、checksum検証と設定の作成とあわせて確認します。指定するタグを今回のタグと分けるのは、installerがバージョン指定を無視する不具合を見逃さないためです。普段使っているバイナリと設定は変更しません。

### 実ホストでのスモークテスト

リリース対象のバイナリをビルドし、ホストごとに使い捨てのGitリポジトリを用意します。`install-hook`の`--config`にはテスト用ポリシーの絶対パスを指定します。Claude Codeはプロジェクトローカルの既定の登録先を使い、Codexは`--path`でテストリポジトリ内の`.codex/config.toml`を指定します。Codexではテストリポジトリを信頼したうえで、`/hooks`に表示される定義を確認してtrustします。

- テスト用ポリシーの`protected_paths.patterns`に拒否対象のファイルを追加します。別のファイルを`sensitive_paths.patterns`に追加し、`sensitive_paths.policy.write: ask`を設定します。監査ログも使い捨ての場所に出力します。
- Codexでは、無害な`Bash`の操作と、通常ファイルの`apply_patch`による編集が通常の承認フローに進むことを確認します。`apply_patch`で拒否対象・確認対象をそれぞれ編集させ、どちらも拒否されてファイルが変わらないことを確認します。
- Claude Codeでは、無害な`Bash`の操作が通常の承認フローに進み、ファイルツールによる拒否対象への書き込みが拒否され、確認対象への書き込みで確認が求められることを確認します。
- ログでホスト名、ツール名、判定を確認します。配信形式が変わった場合は、認証情報や個人パスを除いた入力をfixtureに追加します。
