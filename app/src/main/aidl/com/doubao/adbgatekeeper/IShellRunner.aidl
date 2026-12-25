package com.doubao.adbgatekeeper;

interface IShellRunner {
    void destroy() = 16777114;
    String run(String command) = 1;
    /** 返回 "退出码\n标准输出Base64\n标准错误Base64"，供 ADB 代理端口分离 stdout/stderr 与退出码。 */
    String runV2(String command) = 2;
}
