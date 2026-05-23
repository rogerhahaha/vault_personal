// The 'test_vault_personal' test program.
import vault_personal.aleo;
program test_vault_personal.aleo {
    @test
    @should_fail
    fn test_main_fails() {
        let result: u32 = vault_personal.aleo::main(2u32, 3u32);
        assert_eq(result, 3u32);
    }

    @noupgrade
    constructor() {}
}
