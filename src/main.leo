// =====================================================================
// ZK Vault Personal V1.8-Leo4 (Production-Ready)
// 个人多签金库 + 社交恢复系统
// =====================================================================
// Leo 4 翻译说明：
//   原 V1.0~V1.8 基于 Leo 3.x 的两段式 async transition + async function
//   Leo 4 改为单函数 fn + 内联 return final { ... } 块
//   所有安全语义（mutex / TOCTOU / epoch / 反悔窗口...）100% 保留
//   public 标注：所有写入 mapping 的参数需要 public
//   salt 保持私密（off-chain 计算 hash 后只传 hash 进 final）
// =====================================================================
// 累计安全修复：V1.0(50) → V1.1(85) → V1.2(90) → V1.3(92) → V1.4(95)
//   → V1.5(97) → V1.6(99) → V1.7(99.5) → V1.8(99.8)
// 详见外部审计日志：ZK-Vault-Personal-V1.0-Official-Based.md
// =====================================================================
// 🆕 Leo 4 翻译附带隐私改进（salt 不再上链）
// =====================================================================
//   原 Leo 3.x V1.8 行为：
//     async transition setup_vault(s1...g3, salt) -> Future {
//         return finalize_setup(s1, ..., salt);  // ← salt 作为 finalize
//                                                 //   public input 被上链记录
//     }
//     攻击面：任何人翻 setup 那笔交易，能在链上看到 salt 明文。
//     INIT_COMMITMENT 的"加 entropy 防预计算"承诺被削弱。
//
//   Leo 4 V1.8 行为：
//     fn setup_vault(public s1...g3, salt: field) -> Final {
//         let computed = BHP256::hash_to_field([..., salt]);  // off-chain
//         return final {
//             assert_eq(computed, INIT_COMMITMENT);  // ← 只有 hash 上链
//         };
//     }
//     salt 永远只在 ZK 证明内部使用，不进 final {} 块，链上不可见。
//
//   实际安全收益评估：
//     - Pre-setup：salt 本来就在用户本地，跟链无关，无影响
//     - Setup 那一刻：Leo 3.x 暴露 salt；Leo 4 不暴露 → 隐私改进
//     - Post-setup：六地址都已在 mapping 公开，salt 暴露与否对运行期安全无影响
//     - 性质：Nice-to-have 隐私改进，非关键安全修复
//   不为此跳 V1.9 编号 —— V1.9 留给真正修结构性问题的改动。
// =====================================================================

// PHASE 1 编译验证：暂时不接入跨程序 token 转账
// 部署时取消注释 + 写跨程序调用
// import token_program.aleo;

program vault_personal.aleo {

    // =================================================================
    // ============ 模块 0: 编译时常量 ===================================
    // =================================================================

    // ⭐ INIT_COMMITMENT：6 地址 + salt 的 BHP256 hash
    // 2026-05-23 testnet 部署用
    // 对应 secrets 见桌面 VAULT-SECRETS-请勿分享.txt
    const INIT_COMMITMENT: field = 4228165663959710708611599482015838958854513740711346323456421326969595167277field;

    // 时间锁
    const SIGNER_RECOVERY_DELAY:   u32 = 60480u32;     // ~7 天
    const GUARDIAN_RECOVERY_DELAY: u32 = 120960u32;    // ~14 天
    const RECOVERY_EXPIRE_BUFFER:  u32 = 8640u32;      // ~1 天
    const RECOVERY_STALE_BUFFER:   u32 = 120960u32;    // ~14 天兜底
    const MIN_PROPOSAL_EXPIRY:     u32 = 360u32;       // ~1 小时
    const MAX_PROPOSAL_EXPIRY:     u32 = 60480u32;     // ~7 天

    // 阈值
    const APPROVAL_THRESHOLD: u8 = 2u8;
    const GUARDIAN_THRESHOLD: u8 = 2u8;
    const UNPAUSE_THRESHOLD:  u8 = 2u8;


    // =================================================================
    // ============ 模块 1: 数据结构 ====================================
    // =================================================================

    struct Proposal {
        target: address,
        amount: u64,
        token_id: field,
        proposer: address,
        memo: field,
        created_at: u32,
        expires_at: u32,
        epoch: u32,
        executed: bool,
        cancelled: bool,
    }

    struct ApprovalKey {
        proposal_id: u64,
        signer: address,
        epoch: u32,
    }

    struct Recovery {
        old_signer: address,
        new_signer: address,
        initiator: address,
        initiator_is_guardian: bool,
        memo: field,
        created_at: u32,
        executable_after: u32,
        guardian_approvals: u8,
        executed: bool,
        cancelled: bool,
    }

    struct GuardianVoteKey {
        recovery_id: u64,
        guardian: address,
    }

    struct UnpauseVoteKey {
        pause_epoch: u32,
        signer: address,
    }


    // =================================================================
    // ============ 模块 1.5: Mappings ==================================
    // =================================================================

    mapping is_signer:   address => bool;
    mapping is_guardian: address => bool;

    mapping proposals:        u64 => Proposal;
    mapping approvals:        ApprovalKey => bool;
    mapping approval_count:   u64 => u8;
    mapping next_proposal_id: u8 => u64;

    mapping recoveries:                    u64 => Recovery;
    mapping guardian_votes:                GuardianVoteKey => bool;
    mapping next_recovery_id:              u8 => u64;
    mapping proposer_has_active_recovery:  address => bool;

    // V1.7[B] mutex 只能由 execute/expire 清，cancel 不清
    mapping has_pending_for_signer: address => bool;

    mapping setup_done:    u8 => bool;
    mapping paused:        u8 => bool;
    mapping current_epoch: u8 => u32;

    mapping pause_epoch:        u8 => u32;
    mapping unpause_votes:      UnpauseVoteKey => bool;
    mapping unpause_vote_count: u32 => u8;


    // =================================================================
    // ============ 模块 2: Constructor + Setup =========================
    // =================================================================
    // Leo 4 改动：constructor 必须为空，初始化用 setup_vault + get_or_use

    @noupgrade
    constructor() {}

    fn setup_vault(
        public s1: address, public s2: address, public s3: address,
        public g1: address, public g2: address, public g3: address,
        salt: field,
    ) -> Final {
        // off-chain：地址互异性检查 + 计算 hash commitment（salt 不上链）
        assert_neq(s1, s2); assert_neq(s1, s3); assert_neq(s2, s3);
        assert_neq(g1, g2); assert_neq(g1, g3); assert_neq(g2, g3);
        assert_neq(s1, g1); assert_neq(s1, g2); assert_neq(s1, g3);
        assert_neq(s2, g1); assert_neq(s2, g2); assert_neq(s2, g3);
        assert_neq(s3, g1); assert_neq(s3, g2); assert_neq(s3, g3);

        let computed: field = BHP256::hash_to_field([
            s1 as field, s2 as field, s3 as field,
            g1 as field, g2 as field, g3 as field,
            salt
        ]);

        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(!done);
            assert_eq(computed, INIT_COMMITMENT);

            Mapping::set(is_signer, s1, true);
            Mapping::set(is_signer, s2, true);
            Mapping::set(is_signer, s3, true);
            Mapping::set(is_guardian, g1, true);
            Mapping::set(is_guardian, g2, true);
            Mapping::set(is_guardian, g3, true);

            Mapping::set(setup_done, 0u8, true);
            // Leo 4 改动：constructor 不能初始化，所以在 setup 时初始化
            Mapping::set(current_epoch, 0u8, 1u32);
        };
    }


    // =================================================================
    // ============ 模块 3: 转账提案 ====================================
    // =================================================================

    fn propose_transfer(
        public target: address,
        public amount: u64,
        public token_id: field,
        public memo: field,
        public expiry_blocks: u32,
    ) -> Final {
        assert(amount > 0u64);
        assert_neq(memo, 0field);
        assert_neq(target, self.address);
        let caller: address = self.signer;

        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let is_paused: bool = Mapping::get_or_use(paused, 0u8, false);
            assert(!is_paused);

            let valid: bool = Mapping::get_or_use(is_signer, caller, false);
            assert(valid);

            assert(expiry_blocks >= MIN_PROPOSAL_EXPIRY);
            assert(expiry_blocks <= MAX_PROPOSAL_EXPIRY);

            let id: u64 = Mapping::get_or_use(next_proposal_id, 0u8, 0u64);
            let epoch: u32 = Mapping::get_or_use(current_epoch, 0u8, 1u32);

            Mapping::set(proposals, id, Proposal {
                target: target,
                amount: amount,
                token_id: token_id,
                proposer: caller,
                memo: memo,
                created_at: block.height,
                expires_at: block.height + expiry_blocks,
                epoch: epoch,
                executed: false,
                cancelled: false,
            });

            let key: ApprovalKey = ApprovalKey {
                proposal_id: id,
                signer: caller,
                epoch: epoch,
            };
            Mapping::set(approvals, key, true);
            Mapping::set(approval_count, id, 1u8);

            Mapping::set(next_proposal_id, 0u8, id + 1u64);
        };
    }

    fn approve_proposal(public proposal_id: u64) -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let is_paused: bool = Mapping::get_or_use(paused, 0u8, false);
            assert(!is_paused);

            let exists: bool = Mapping::contains(proposals, proposal_id);
            assert(exists);

            let proposal: Proposal = Mapping::get(proposals, proposal_id);

            let valid: bool = Mapping::get_or_use(is_signer, caller, false);
            assert(valid);

            assert(!proposal.executed);
            assert(!proposal.cancelled);
            assert(block.height < proposal.expires_at);

            let current: u32 = Mapping::get_or_use(current_epoch, 0u8, 1u32);
            assert_eq(proposal.epoch, current);

            let key: ApprovalKey = ApprovalKey {
                proposal_id: proposal_id,
                signer: caller,
                epoch: proposal.epoch,
            };
            let already: bool = Mapping::get_or_use(approvals, key, false);
            assert(!already);

            Mapping::set(approvals, key, true);
            let count: u8 = Mapping::get(approval_count, proposal_id);
            Mapping::set(approval_count, proposal_id, count + 1u8);
        };
    }

    fn cancel_proposal(public proposal_id: u64) -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let exists: bool = Mapping::contains(proposals, proposal_id);
            assert(exists);

            let proposal: Proposal = Mapping::get(proposals, proposal_id);

            assert_eq(caller, proposal.proposer);
            assert(!proposal.executed);
            assert(!proposal.cancelled);

            // 路径 1：未达阈值
            let count: u8 = Mapping::get(approval_count, proposal_id);
            let path1_ok: bool = count < APPROVAL_THRESHOLD;
            // 路径 2：epoch 不匹配（recovery/pause 后废提案）
            let current: u32 = Mapping::get_or_use(current_epoch, 0u8, 1u32);
            let path2_ok: bool = proposal.epoch != current;

            assert(path1_ok || path2_ok);

            Mapping::set(proposals, proposal_id, Proposal {
                target: proposal.target,
                amount: proposal.amount,
                token_id: proposal.token_id,
                proposer: proposal.proposer,
                memo: proposal.memo,
                created_at: proposal.created_at,
                expires_at: proposal.expires_at,
                epoch: proposal.epoch,
                executed: proposal.executed,
                cancelled: true,
            });
        };
    }

    // PHASE 1 编译验证：跨程序 token transfer 暂时不实现
    // 部署时新增 fn execute_proposal_with_transfer 调用 token_program/transfer_public


    // =================================================================
    // ============ 模块 4: Recovery (社交恢复) ⭐核心 ==================
    // =================================================================

    fn propose_recovery(
        public old_signer: address,
        public new_signer: address,
        public memo: field,
    ) -> Final {
        assert_neq(memo, 0field);
        assert_neq(old_signer, new_signer);
        let caller: address = self.signer;
        let from_guardian: bool = false;

        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            // signer path：caller 必须是 signer
            let valid: bool = Mapping::get_or_use(is_signer, caller, false);
            assert(valid);

            let old_valid: bool = Mapping::get_or_use(is_signer, old_signer, false);
            assert(old_valid);

            let new_is_signer: bool = Mapping::get_or_use(is_signer, new_signer, false);
            assert(!new_is_signer);

            let new_is_guardian: bool = Mapping::get_or_use(is_guardian, new_signer, false);
            assert(!new_is_guardian);

            // V1.1[H-2] 发起者维度互斥锁
            let mine_active: bool = Mapping::get_or_use(proposer_has_active_recovery, caller, false);
            assert(!mine_active);

            // V1.5[#3] 同一 old_signer 维度的互斥锁
            let target_occupied: bool = Mapping::get_or_use(has_pending_for_signer, old_signer, false);
            assert(!target_occupied);

            // V1.7[#1] 禁止自指 recovery
            assert_neq(caller, old_signer);

            let id: u64 = Mapping::get_or_use(next_recovery_id, 0u8, 0u64);

            Mapping::set(recoveries, id, Recovery {
                old_signer: old_signer,
                new_signer: new_signer,
                initiator: caller,
                initiator_is_guardian: from_guardian,
                memo: memo,
                created_at: block.height,
                executable_after: block.height + SIGNER_RECOVERY_DELAY,
                guardian_approvals: 0u8,
                executed: false,
                cancelled: false,
            });

            Mapping::set(next_recovery_id, 0u8, id + 1u64);
            Mapping::set(proposer_has_active_recovery, caller, true);
            // V1.7[#2] 只设 bool mutex（u64 mapping 已删除）
            Mapping::set(has_pending_for_signer, old_signer, true);
        };
    }

    fn propose_recovery_by_guardian(
        public old_signer: address,
        public new_signer: address,
        public memo: field,
    ) -> Final {
        assert_neq(memo, 0field);
        assert_neq(old_signer, new_signer);
        let caller: address = self.signer;
        let from_guardian: bool = true;

        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            // guardian path：caller 必须是 guardian
            let is_g: bool = Mapping::get_or_use(is_guardian, caller, false);
            assert(is_g);

            let old_valid: bool = Mapping::get_or_use(is_signer, old_signer, false);
            assert(old_valid);

            let new_is_signer: bool = Mapping::get_or_use(is_signer, new_signer, false);
            assert(!new_is_signer);

            let new_is_guardian: bool = Mapping::get_or_use(is_guardian, new_signer, false);
            assert(!new_is_guardian);

            // V1.1[H-2] 发起者维度互斥锁
            let mine_active: bool = Mapping::get_or_use(proposer_has_active_recovery, caller, false);
            assert(!mine_active);

            // V1.5[#3] 同一 old_signer 维度的互斥锁
            let target_occupied: bool = Mapping::get_or_use(has_pending_for_signer, old_signer, false);
            assert(!target_occupied);

            // V1.7[#1] 禁止自指 recovery — 防御深度（当前形式冗余但保留）
            //
            // 【当前状态】：
            //   guardian path：caller ∈ is_guardian，old_signer ∈ is_signer
            //   setup_vault 阶段已 assert 两个集合不交集（15 个 assert_neq）
            //   且 V1.0~V1.8 没有任何接口允许 guardian/signer 集合变动
            //   → 此 assert 在当前版本下"天然成立"，会被电路优化掉大部分约束
            //
            // 【未来风险】：
            //   V2.0 计划加 propose_guardian_rotation
            //     - 允许 guardian 集合动态变更
            //     - 可能出现"曾经是 signer 的地址在切换后成为 guardian"
            //   届时 caller (guardian) == old_signer (signer) 就**可能**发生
            //   → 此 assert 变为真实防御（防 X 被切换身份后自占 mutex）
            //
            // 【circuit 开销】：
            //   一个 assert_neq(address, address) ≈ 5 个 field 比较约束
            //   占总 550 statements 的 < 1%，可忽略
            //
            // ⚠️ 未来 reviewer / V2.0 重构者：不要因"当前冗余"而删除此行
            assert_neq(caller, old_signer);

            let id: u64 = Mapping::get_or_use(next_recovery_id, 0u8, 0u64);

            // V1.6[#5] guardian initiator 自动算一票
            Mapping::set(recoveries, id, Recovery {
                old_signer: old_signer,
                new_signer: new_signer,
                initiator: caller,
                initiator_is_guardian: from_guardian,
                memo: memo,
                created_at: block.height,
                executable_after: block.height + GUARDIAN_RECOVERY_DELAY,
                guardian_approvals: 1u8,
                executed: false,
                cancelled: false,
            });

            // V1.6[#5] 写入 guardian_votes，防止 initiator 再投一次
            let init_vote_key: GuardianVoteKey = GuardianVoteKey {
                recovery_id: id,
                guardian: caller,
            };
            Mapping::set(guardian_votes, init_vote_key, true);

            Mapping::set(next_recovery_id, 0u8, id + 1u64);
            Mapping::set(proposer_has_active_recovery, caller, true);
            Mapping::set(has_pending_for_signer, old_signer, true);
        };
    }

    fn approve_recovery(public recovery_id: u64) -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let exists: bool = Mapping::contains(recoveries, recovery_id);
            assert(exists);

            let recovery: Recovery = Mapping::get(recoveries, recovery_id);
            assert(!recovery.executed);
            assert(!recovery.cancelled);
            assert(block.height < recovery.executable_after);

            let is_g: bool = Mapping::get_or_use(is_guardian, caller, false);
            assert(is_g);

            let vote_key: GuardianVoteKey = GuardianVoteKey {
                recovery_id: recovery_id,
                guardian: caller,
            };
            let already: bool = Mapping::get_or_use(guardian_votes, vote_key, false);
            assert(!already);

            Mapping::set(guardian_votes, vote_key, true);

            Mapping::set(recoveries, recovery_id, Recovery {
                old_signer: recovery.old_signer,
                new_signer: recovery.new_signer,
                initiator: recovery.initiator,
                initiator_is_guardian: recovery.initiator_is_guardian,
                memo: recovery.memo,
                created_at: recovery.created_at,
                executable_after: recovery.executable_after,
                guardian_approvals: recovery.guardian_approvals + 1u8,
                executed: recovery.executed,
                cancelled: recovery.cancelled,
            });
        };
    }

    // V1.8[#1] Guardian 可撤回自己的投票（修 CRITICAL 反悔窗口不对称）
    fn revoke_guardian_vote(public recovery_id: u64) -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let exists: bool = Mapping::contains(recoveries, recovery_id);
            assert(exists);

            let recovery: Recovery = Mapping::get(recoveries, recovery_id);
            assert(!recovery.executed);
            assert(!recovery.cancelled);
            // 时间窗对称 approve：仅在 executable_after 之前可撤
            assert(block.height < recovery.executable_after);

            let is_g: bool = Mapping::get_or_use(is_guardian, caller, false);
            assert(is_g);

            let vote_key: GuardianVoteKey = GuardianVoteKey {
                recovery_id: recovery_id,
                guardian: caller,
            };
            // 必须真的投过才能撤（防 u8 下溢 + 防撤未投的票）
            let voted: bool = Mapping::get_or_use(guardian_votes, vote_key, false);
            assert(voted);

            Mapping::set(guardian_votes, vote_key, false);

            Mapping::set(recoveries, recovery_id, Recovery {
                old_signer: recovery.old_signer,
                new_signer: recovery.new_signer,
                initiator: recovery.initiator,
                initiator_is_guardian: recovery.initiator_is_guardian,
                memo: recovery.memo,
                created_at: recovery.created_at,
                executable_after: recovery.executable_after,
                guardian_approvals: recovery.guardian_approvals - 1u8,
                executed: recovery.executed,
                cancelled: recovery.cancelled,
            });
        };
    }

    fn cancel_recovery(public recovery_id: u64) -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let exists: bool = Mapping::contains(recoveries, recovery_id);
            assert(exists);

            let recovery: Recovery = Mapping::get(recoveries, recovery_id);
            assert(!recovery.executed);
            assert(!recovery.cancelled);
            assert(block.height < recovery.executable_after);

            // V1.6[#2] 只允许 initiator cancel（修 1-vs-N 否决）
            assert_eq(caller, recovery.initiator);

            Mapping::set(recoveries, recovery_id, Recovery {
                old_signer: recovery.old_signer,
                new_signer: recovery.new_signer,
                initiator: recovery.initiator,
                initiator_is_guardian: recovery.initiator_is_guardian,
                memo: recovery.memo,
                created_at: recovery.created_at,
                executable_after: recovery.executable_after,
                guardian_approvals: recovery.guardian_approvals,
                executed: recovery.executed,
                cancelled: true,
            });

            // initiator 槽位释放
            Mapping::set(proposer_has_active_recovery, recovery.initiator, false);

            // V1.7[B] 故意不清 has_pending_for_signer
            // 强制 mutex 走 expire 路径清理（杀 Guardian-variant DoS）
        };
    }

    fn execute_recovery(public recovery_id: u64) -> Final {
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            // V1.6[#1] 撤销 V1.4[HIGH-1]：recovery 不再被 pause 阻挡（修 pause-loop DoS）

            let exists: bool = Mapping::contains(recoveries, recovery_id);
            assert(exists);

            let recovery: Recovery = Mapping::get(recoveries, recovery_id);
            assert(!recovery.executed);
            assert(!recovery.cancelled);
            assert(block.height >= recovery.executable_after);
            assert(recovery.guardian_approvals >= GUARDIAN_THRESHOLD);

            // TOCTOU 重校验
            let old_still: bool = Mapping::get_or_use(is_signer, recovery.old_signer, false);
            assert(old_still);

            let new_already: bool = Mapping::get_or_use(is_signer, recovery.new_signer, false);
            assert(!new_already);

            let new_is_g: bool = Mapping::get_or_use(is_guardian, recovery.new_signer, false);
            assert(!new_is_g);

            // 替换签名者
            Mapping::set(is_signer, recovery.old_signer, false);
            Mapping::set(is_signer, recovery.new_signer, true);

            // V1.4[MEDIUM-2] 清理 old_signer 的发起者槽位
            Mapping::set(proposer_has_active_recovery, recovery.old_signer, false);

            Mapping::set(recoveries, recovery_id, Recovery {
                old_signer: recovery.old_signer,
                new_signer: recovery.new_signer,
                initiator: recovery.initiator,
                initiator_is_guardian: recovery.initiator_is_guardian,
                memo: recovery.memo,
                created_at: recovery.created_at,
                executable_after: recovery.executable_after,
                guardian_approvals: recovery.guardian_approvals,
                executed: true,
                cancelled: false,
            });

            Mapping::set(proposer_has_active_recovery, recovery.initiator, false);

            // V1.5[#3] 清除 old_signer 互斥锁（execute 路径正常释放）
            Mapping::set(has_pending_for_signer, recovery.old_signer, false);

            // epoch +1（作废所有 pending 提案，强制重新审批）
            let current: u32 = Mapping::get_or_use(current_epoch, 0u8, 1u32);
            Mapping::set(current_epoch, 0u8, current + 1u32);
        };
    }

    fn expire_recovery(public recovery_id: u64) -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            // V1.5[#4] 权限：必须是 signer 或 guardian（防路人销毁合法 recovery）
            let is_s: bool = Mapping::get_or_use(is_signer, caller, false);
            let is_g: bool = Mapping::get_or_use(is_guardian, caller, false);
            assert(is_s || is_g);

            let exists: bool = Mapping::contains(recoveries, recovery_id);
            assert(exists);

            let recovery: Recovery = Mapping::get(recoveries, recovery_id);
            assert(!recovery.executed);
            // V1.7[B] 删除 assert(!recovery.cancelled)
            // 允许 expire 清理已 cancelled 的 mutex（V1.7 配套清理路径）

            // V1.6[#3] old_signer 不能自销 recovery
            assert_neq(caller, recovery.old_signer);

            // 路径 1：未达阈值 + 1 天 buffer
            let time_buf_1_ok: bool = block.height >= recovery.executable_after + RECOVERY_EXPIRE_BUFFER;
            let under_threshold: bool = recovery.guardian_approvals < GUARDIAN_THRESHOLD;
            let path1_ok: bool = time_buf_1_ok && under_threshold;

            // 路径 2：14 天 stale buffer 兜底（TOCTOU 死锁场景）
            let path2_ok: bool = block.height >= recovery.executable_after + RECOVERY_STALE_BUFFER;

            assert(path1_ok || path2_ok);

            Mapping::set(recoveries, recovery_id, Recovery {
                old_signer: recovery.old_signer,
                new_signer: recovery.new_signer,
                initiator: recovery.initiator,
                initiator_is_guardian: recovery.initiator_is_guardian,
                memo: recovery.memo,
                created_at: recovery.created_at,
                executable_after: recovery.executable_after,
                guardian_approvals: recovery.guardian_approvals,
                executed: false,
                cancelled: true,
            });

            Mapping::set(proposer_has_active_recovery, recovery.initiator, false);

            // V1.5[#3] 清除 old_signer 互斥锁（expire 路径释放）
            // V1.7[B] 此清理对 cancelled recovery 也生效（B 设计核心）
            Mapping::set(has_pending_for_signer, recovery.old_signer, false);
        };
    }


    // =================================================================
    // ============ 模块 5: Emergency Pause + Unpause ===================
    // =================================================================

    fn emergency_pause() -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let valid: bool = Mapping::get_or_use(is_signer, caller, false);
            assert(valid);

            let is_already_paused: bool = Mapping::get_or_use(paused, 0u8, false);
            assert(!is_already_paused);

            Mapping::set(paused, 0u8, true);

            let pe: u32 = Mapping::get_or_use(pause_epoch, 0u8, 0u32);
            Mapping::set(pause_epoch, 0u8, pe + 1u32);

            // V1.6[#7] emergency_pause 同时 bump current_epoch（作废 pending 提案）
            let cur: u32 = Mapping::get_or_use(current_epoch, 0u8, 1u32);
            Mapping::set(current_epoch, 0u8, cur + 1u32);
        };
    }

    fn vote_unpause() -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let is_p: bool = Mapping::get_or_use(paused, 0u8, false);
            assert(is_p);

            let valid: bool = Mapping::get_or_use(is_signer, caller, false);
            assert(valid);

            let pe: u32 = Mapping::get_or_use(pause_epoch, 0u8, 0u32);

            let vk: UnpauseVoteKey = UnpauseVoteKey {
                pause_epoch: pe,
                signer: caller,
            };
            let already: bool = Mapping::get_or_use(unpause_votes, vk, false);
            assert(!already);

            Mapping::set(unpause_votes, vk, true);
            let count: u8 = Mapping::get_or_use(unpause_vote_count, pe, 0u8);
            let new_count: u8 = count + 1u8;
            Mapping::set(unpause_vote_count, pe, new_count);

            if new_count >= UNPAUSE_THRESHOLD {
                Mapping::set(paused, 0u8, false);
                Mapping::set(pause_epoch, 0u8, pe + 1u32);
            }
        };
    }

    fn cancel_unpause_vote() -> Final {
        let caller: address = self.signer;
        return final {
            let done: bool = Mapping::get_or_use(setup_done, 0u8, false);
            assert(done);

            let is_p: bool = Mapping::get_or_use(paused, 0u8, false);
            assert(is_p);

            let valid: bool = Mapping::get_or_use(is_signer, caller, false);
            assert(valid);

            let pe: u32 = Mapping::get_or_use(pause_epoch, 0u8, 0u32);

            let vk: UnpauseVoteKey = UnpauseVoteKey {
                pause_epoch: pe,
                signer: caller,
            };

            let voted: bool = Mapping::get_or_use(unpause_votes, vk, false);
            assert(voted);

            Mapping::set(unpause_votes, vk, false);
            let count: u8 = Mapping::get(unpause_vote_count, pe);
            Mapping::set(unpause_vote_count, pe, count - 1u8);
        };
    }
}
