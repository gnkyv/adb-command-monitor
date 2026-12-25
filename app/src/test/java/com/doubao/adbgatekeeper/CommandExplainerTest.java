package com.doubao.adbgatekeeper;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CommandExplainerTest {

    @Test
    public void explainsSafeCommands() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("pm list packages -3");
        String purpose = CommandExplainer.describePurpose(a);
        assertTrue(purpose.contains("列出已安装的应用包"));
        assertTrue(CommandExplainer.describeRisk(a).contains("安全"));
        assertTrue(CommandExplainer.describeLoss(a).contains("不会造成直接的数据或财产损失"));
    }

    @Test
    public void explainsHighRiskPurposeRiskAndLoss() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("pm clear com.example");
        assertTrue(CommandExplainer.describePurpose(a).contains("清除指定应用的全部私有数据"));
        String risk = CommandExplainer.describeRisk(a);
        assertTrue(risk.contains("高风险"));
        assertTrue(risk.contains("清除应用数据"));
        String loss = CommandExplainer.describeLoss(a);
        assertTrue(loss.contains("全部私有数据会被清空"));
    }

    @Test
    public void explainsMediumRiskLoss() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("am force-stop com.example");
        assertTrue(CommandExplainer.describePurpose(a).contains("强制停止指定应用"));
        assertTrue(CommandExplainer.describeLoss(a).contains("未保存的数据可能丢失"));
    }

    @Test
    public void explainsCompoundCommandHint() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("pm list packages | grep example");
        String purpose = CommandExplainer.describePurpose(a);
        assertTrue(purpose.contains("列出已安装的应用包"));
        assertTrue(purpose.contains("复合命令"));
    }

    @Test
    public void wrapperCommandPurposeResolved() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("timeout 10 pm clear com.example");
        assertTrue(CommandExplainer.describePurpose(a).contains("清除指定应用的全部私有数据"));

        RiskAnalyzer.Assessment b = RiskAnalyzer.analyze("setsid am force-stop com.example");
        assertTrue(CommandExplainer.describePurpose(b).contains("强制停止指定应用"));
    }

    @Test
    public void contentWriteLossIsDataNotPrivacy() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("content delete --uri content://example");
        String loss = CommandExplainer.describeLoss(a);
        assertTrue(loss.contains("新增、覆盖或删除"));
        assertFalse(loss.contains("泄露"));

        RiskAnalyzer.Assessment b = RiskAnalyzer.analyze("content query --uri content://example");
        String readLoss = CommandExplainer.describeLoss(b);
        assertTrue(readLoss.contains("隐私"));
    }

    @Test
    public void oneLineFlattensAndTruncates() {
        String s = CommandExplainer.oneLine("第一行\n第二行   还有空格", 100);
        assertFalse(s.contains("\n"));
        assertTrue(s.startsWith("第一行 第二行"));
        String cut = CommandExplainer.oneLine("1234567890", 5);
        assertTrue(cut.endsWith("…"));
        assertTrue(cut.length() <= 5);
    }
}
