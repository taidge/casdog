# MySQL / MariaDB 同步器

正常 Syncer CRUD 的 `type` 为 `Database`，`database_type` 可选 `mysql` 或 `mariadb`。填写 Host、Port、User、Password、Database、Table 与 `table_columns`。使用最小权限源账户：只读同步需相关表的 SELECT 权限；明确开启写回后，还需目标表的 INSERT / UPDATE 权限。同步不会执行源 DELETE。

私网与 loopback 地址默认拒绝连接，包括由租户管理员创建的记录。真实全局管理员需通过 `/api/syncers/{id}/network-approval` 审核当前地址、数据库、映射、凭据与 TLS 配置；接口 `POST {"allow_private":true}` 批准、`DELETE` 撤销。配置变更后需重批，所有权名称不构成批准。DNS 答案经过共享网络策略检查后直接传给驱动固定连接地址，TLS 仍验证原始 Host。执行复核审批世代，撤销后再批准不会复活旧的进行中工作。

`ssl_mode` 默认或空值为 `verify-full`：必须 TLS，并验证证书信任链和 Host。显式 `verify-ca` 保留信任链检查；`require` 要求加密但不验证证书身份；`disable` 明确关闭 TLS，适合已单独审核的隔离本机测试。`prefer` 等可能降级的模式拒绝保存，不会因握手失败偷偷重试明文。当前使用系统/内置可信 CA；未提供租户任意证书文件读取接口。

源表和 affiliation 表必须是 InnoDB 基表，所有读取来自同一 Repeatable Read、只读一致性快照。表名可写 `people` 或 `configured_database.people`，不能跨配置数据库。映射支持 UTF-8 文本及整数列；二进制、浮点、日期、JSON 等其他类型目前明确拒绝。名称使用简单 ASCII SQL 标识符，支持只读的 `first_name+last_name` 拼接。限制为每表 10,000 行、32 MiB 快照、每字段 64 KiB，连接包上限 1 MiB。部分读取、坏行、过大快照或非事务表失败时，本地用户导入和缺失用户禁用全部回滚。

整数部门 ID 应映射到 `Score`，并配置 `affiliation_table`（整数 `id`、文本 `name`），沿用上游的部门名称解析和反向写回语义。稳定源 ID 应作为唯一主映射；它被记录为外部身份，通过当前租户和同步器的稳定链接定位用户，不作为可接管其他租户用户的本地 UUID。同步不能改管理员身份或组织归属。

写回复用持久 `syncer_operations`：本地意图先提交，再在源事务中锁定一行，比较原始快照后 INSERT / UPDATE。映射主键必须非 NULL，且具有完整、单列唯一索引。开启严格 SQL 模式，写后重读检查类型转换或截断；失败回滚源事务。两端同时修改会报告冲突，需明确协调版本。远端已提交而本地确认失败时，重试识别同一目标状态并确认，不重复触发 UPDATE。源上已有哈希算法不会因为本地升级自动替换为另一种不兼容格式。

密码读取使用现有 credential 验证与升级流程；写回要求 `Password.isHashed=true` 和受支持编码。新本地账户需要可导出的稳定键，例如 `Name`，并明确配置 `PasswordType` 输出列，不能把明文凭据导出。

真实回归目标为 `syncer_mysql_tests`，需要迁移后的 `CASDOG_TEST_DATABASE_URL` 和单独真实实例的 `CASDOG_TEST_MYSQL_URL`。测试为每个场景创建随机源数据库，覆盖正常 CRUD/审批、读取、密码升级、写回、冲突、并发源快照及远端提交后恢复。本机 MariaDB 证据不能冒称所有 MySQL 服务器版本或生产 TLS 配置已验收。Keycloak 源仍仅支持 PostgreSQL；SQLite 和 SSH 隧道不在本次实现范围内。

实现依据为上游 `object/syncer_database.go` 的真实数据库读写契约，以及驱动的[固定 DNS 地址选项](https://docs.rs/mysql_async/0.37.1/mysql_async/struct.OptsBuilder.html#method.resolved_ips)和 MariaDB 的[一致性快照事务](https://mariadb.com/docs/server/ha-and-performance/standard-replication/enhancements-for-start-transaction-with-consistent-snapshot)。
