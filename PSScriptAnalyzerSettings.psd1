@{
    # Used by the PSScriptAnalyzer check (.github/workflows/checks.yml). ad360 runs in Windows PowerShell 5.1.
    Severity     = @('Error', 'Warning')
    ExcludeRules = @('PSAvoidUsingWriteHost')
    Rules        = @{
        PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1', '7.0') }
    }
}
