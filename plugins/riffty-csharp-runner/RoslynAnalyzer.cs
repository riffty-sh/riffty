using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace RifftyCSharpRunner;

public static class RoslynAnalyzer
{
    private static readonly Lazy<IReadOnlyList<MetadataReference>> TrustedReferences = new(LoadTrustedReferences);

    private static IReadOnlyList<MetadataReference> LoadTrustedReferences()
    {
        var refs = new List<MetadataReference>();
        var tpa = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        if (!string.IsNullOrEmpty(tpa))
        {
            foreach (var path in tpa.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                if (File.Exists(path))
                {
                    refs.Add(MetadataReference.CreateFromFile(path));
                }
            }
        }
        else
        {
            refs.Add(MetadataReference.CreateFromFile(typeof(object).Assembly.Location));
            refs.Add(MetadataReference.CreateFromFile(typeof(Task).Assembly.Location));
            refs.Add(MetadataReference.CreateFromFile(typeof(System.Security.Cryptography.MD5).Assembly.Location));
            refs.Add(MetadataReference.CreateFromFile(typeof(System.Net.Http.HttpClient).Assembly.Location));
        }
        return refs;
    }

    public static List<SemanticDiagnostic> AnalyzeWorkspace(IReadOnlyList<InputFile> files)
    {
        var trees = new List<(InputFile File, SyntaxTree Tree)>(files.Count);
        foreach (var file in files)
        {
            var tree = CSharpSyntaxTree.ParseText(file.Source, path: file.Path);
            trees.Add((file, tree));
        }

        var compilation = CSharpCompilation.Create(
            assemblyName: "RifftySemanticAnalysis",
            syntaxTrees: trees.Select(t => t.Tree),
            references: TrustedReferences.Value,
            options: new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary)
        );

        var idisposableType = compilation.GetTypeByMetadataName("System.IDisposable");
        var iasyncDisposableType = compilation.GetTypeByMetadataName("System.IAsyncDisposable");

        var results = new List<SemanticDiagnostic>();
        foreach (var (file, tree) in trees)
        {
            var model = compilation.GetSemanticModel(tree);
            var root = tree.GetRoot();
            var source = file.Source;

            AnalyzeWeakCrypto(file.Path, source, root, model, results);
            AnalyzeSyncOverAsync(file.Path, source, root, model, results);
            AnalyzeUndisposedLocals(file.Path, source, root, model, idisposableType, iasyncDisposableType, results);
        }

        results.Sort((a, b) =>
        {
            var cmp = string.CompareOrdinal(a.Path, b.Path);
            if (cmp != 0) return cmp;
            cmp = a.Start.CompareTo(b.Start);
            if (cmp != 0) return cmp;
            cmp = a.End.CompareTo(b.End);
            if (cmp != 0) return cmp;
            return string.CompareOrdinal(a.RuleId, b.RuleId);
        });

        return results;
    }

    /// <summary>
    /// Converts a UTF-16 char offset (Roslyn TextSpan) into an exact UTF-8 byte offset (Rust TextRange).
    /// </summary>
    public static int Utf16ToUtf8Offset(string source, int utf16Index)
    {
        var clamped = Math.Clamp(utf16Index, 0, source.Length);
        return Encoding.UTF8.GetByteCount(source.AsSpan(0, clamped));
    }

    private static bool IsSuppressed(string source, SyntaxNode node, string ruleId)
    {
        var lineSpan = node.GetLocation().GetLineSpan();
        var lineIdx = lineSpan.StartLinePosition.Line;
        var lines = source.Split('\n');
        bool CheckLine(int idx)
        {
            if (idx < 0 || idx >= lines.Length) return false;
            var text = lines[idx];
            var pos = text.IndexOf("riffty:", StringComparison.Ordinal);
            if (pos < 0) return false;
            var rest = text[(pos + "riffty:".Length)..];
            var ig = rest.IndexOf("ignore", StringComparison.Ordinal);
            if (ig < 0) return false;
            var after = rest[(ig + "ignore".Length)..].TrimStart();
            if (after.StartsWith('['))
            {
                var end = after.IndexOf(']');
                if (end > 1)
                {
                    var ids = after[1..end].Split(',');
                    return ids.Any(id =>
                    {
                        var t = id.Trim();
                        return t == "*" || string.Equals(t, ruleId, StringComparison.OrdinalIgnoreCase);
                    });
                }
            }
            return true;
        }
        return CheckLine(lineIdx) || CheckLine(lineIdx - 1);
    }

    /// <summary>
    /// CS-SEM-001: Type-resolved weak cryptography (System.Security.Cryptography.MD5 / SHA1),
    /// catching type aliases (`using WeakHash = System.Security.Cryptography.MD5;`),
    /// `using static`, `Create()`, `HashData(...)`, and obsolete constructors.
    /// </summary>
    private static void AnalyzeWeakCrypto(
        string path,
        string source,
        SyntaxNode root,
        SemanticModel model,
        List<SemanticDiagnostic> outDiags)
    {
        foreach (var inv in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            var sym = model.GetSymbolInfo(inv).Symbol as IMethodSymbol;
            if (sym is null) continue;
            var containing = sym.ContainingType?.ToDisplayString();
            if (containing is not ("System.Security.Cryptography.MD5" or "System.Security.Cryptography.SHA1"))
            {
                continue;
            }
            if (IsSuppressed(source, inv, "CS-SEM-001")) continue;

            var start = Utf16ToUtf8Offset(source, inv.SpanStart);
            var end = Utf16ToUtf8Offset(source, inv.Span.End);

            SuggestedFix? fix = null;
            if (sym.Name == "Create" && inv.ArgumentList.Arguments.Count == 0)
            {
                var replacement = "System.Security.Cryptography.SHA256.Create()";
                fix = new SuggestedFix(
                    Title: "Replace weak hash with System.Security.Cryptography.SHA256.Create()",
                    Applicability: "safe",
                    Edits: [new SuggestedEdit(start, end, replacement)]
                );
            }

            outDiags.Add(new SemanticDiagnostic(
                Path: path,
                RuleId: "CS-SEM-001",
                RuleName: "csharp-sem-weak-crypto",
                Severity: "error",
                Start: start,
                End: end,
                Message: $"Type-resolved weak cryptographic algorithm `{containing}.{sym.Name}(...)` (CWE-327); use `SHA256`.",
                TypeProof: $"Roslyn IMethodSymbol: {containing}.{sym.Name}",
                Fix: fix
            ));
        }

        foreach (var obj in root.DescendantNodes().OfType<ObjectCreationExpressionSyntax>())
        {
            var ty = model.GetTypeInfo(obj).Type;
            var fqn = ty?.ToDisplayString();
            if (fqn is not (
                "System.Security.Cryptography.MD5CryptoServiceProvider"
                or "System.Security.Cryptography.SHA1CryptoServiceProvider"
                or "System.Security.Cryptography.SHA1Managed"))
            {
                continue;
            }
            if (IsSuppressed(source, obj, "CS-SEM-001")) continue;

            var start = Utf16ToUtf8Offset(source, obj.SpanStart);
            var end = Utf16ToUtf8Offset(source, obj.Span.End);
            outDiags.Add(new SemanticDiagnostic(
                Path: path,
                RuleId: "CS-SEM-001",
                RuleName: "csharp-sem-weak-crypto",
                Severity: "error",
                Start: start,
                End: end,
                Message: $"Type-resolved weak cryptographic hash `{fqn}` (CWE-327); replace with `SHA256.Create()`.",
                TypeProof: $"Roslyn ITypeSymbol: {fqn}",
                Fix: new SuggestedFix(
                    Title: "Replace with System.Security.Cryptography.SHA256.Create()",
                    Applicability: "safe",
                    Edits: [new SuggestedEdit(start, end, "System.Security.Cryptography.SHA256.Create()")]
                )
            ));
        }
    }

    private static bool IsInsideAsyncCallable(SyntaxNode node)
    {
        foreach (var anc in node.Ancestors())
        {
            switch (anc)
            {
                case MethodDeclarationSyntax m:
                    return m.Modifiers.Any(SyntaxKind.AsyncKeyword);
                case LocalFunctionStatementSyntax lf:
                    return lf.Modifiers.Any(SyntaxKind.AsyncKeyword);
                case LambdaExpressionSyntax lam:
                    return lam.AsyncKeyword.IsKind(SyntaxKind.AsyncKeyword);
                case AnonymousMethodExpressionSyntax anon:
                    return anon.AsyncKeyword.IsKind(SyntaxKind.AsyncKeyword);
            }
        }
        return false;
    }

    private static bool IsTaskType(ITypeSymbol? type)
    {
        if (type is null) return false;
        var orig = type.OriginalDefinition.ToDisplayString();
        return orig is "System.Threading.Tasks.Task"
            or "System.Threading.Tasks.Task<TResult>"
            or "System.Threading.Tasks.ValueTask"
            or "System.Threading.Tasks.ValueTask<TResult>";
    }

    /// <summary>
    /// CS-SEM-002: Type-resolved sync-over-async `.Result` / `.Wait()` on expressions
    /// whose Roslyn `ITypeSymbol` is `Task` / `Task<T>` / `ValueTask` / `ValueTask<T>`
    /// inside an `async` method (zero false positives on non-Task `.Result` properties).
    /// </summary>
    private static void AnalyzeSyncOverAsync(
        string path,
        string source,
        SyntaxNode root,
        SemanticModel model,
        List<SemanticDiagnostic> outDiags)
    {
        foreach (var memberAccess in root.DescendantNodes().OfType<MemberAccessExpressionSyntax>())
        {
            if (memberAccess.Name.Identifier.ValueText != "Result") continue;
            if (!IsInsideAsyncCallable(memberAccess)) continue;

            var receiverType = model.GetTypeInfo(memberAccess.Expression).Type;
            if (!IsTaskType(receiverType)) continue;
            if (IsSuppressed(source, memberAccess, "CS-SEM-002")) continue;

            var start = Utf16ToUtf8Offset(source, memberAccess.SpanStart);
            var end = Utf16ToUtf8Offset(source, memberAccess.Span.End);
            outDiags.Add(new SemanticDiagnostic(
                Path: path,
                RuleId: "CS-SEM-002",
                RuleName: "csharp-sem-sync-over-async",
                Severity: "error",
                Start: start,
                End: end,
                Message: $"Blocking `.Result` on `{receiverType!.ToDisplayString()}` inside an `async` method can deadlock; use `await`.",
                TypeProof: $"Roslyn ITypeSymbol: {receiverType.ToDisplayString()}",
                Fix: null
            ));
        }

        foreach (var inv in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (inv.Expression is not MemberAccessExpressionSyntax ma) continue;
            if (ma.Name.Identifier.ValueText != "Wait") continue;
            if (!IsInsideAsyncCallable(inv)) continue;

            var receiverType = model.GetTypeInfo(ma.Expression).Type;
            if (!IsTaskType(receiverType)) continue;
            if (IsSuppressed(source, inv, "CS-SEM-002")) continue;

            var start = Utf16ToUtf8Offset(source, inv.SpanStart);
            var end = Utf16ToUtf8Offset(source, inv.Span.End);
            outDiags.Add(new SemanticDiagnostic(
                Path: path,
                RuleId: "CS-SEM-002",
                RuleName: "csharp-sem-sync-over-async",
                Severity: "error",
                Start: start,
                End: end,
                Message: $"Blocking `.Wait()` on `{receiverType!.ToDisplayString()}` inside an `async` method can deadlock; use `await`.",
                TypeProof: $"Roslyn ITypeSymbol: {receiverType.ToDisplayString()}",
                Fix: null
            ));
        }
    }

    private static bool ImplementsInterface(ITypeSymbol? type, INamedTypeSymbol? targetInterface)
    {
        if (type is null || targetInterface is null) return false;
        if (SymbolEqualityComparer.Default.Equals(type, targetInterface)) return true;
        return type.AllInterfaces.Any(i => SymbolEqualityComparer.Default.Equals(i, targetInterface));
    }

    /// <summary>
    /// CS-SEM-003: Type-resolved `System.IDisposable` local object creation not wrapped in
    /// `using` and not returned or explicitly disposed in the enclosing block.
    /// </summary>
    private static void AnalyzeUndisposedLocals(
        string path,
        string source,
        SyntaxNode root,
        SemanticModel model,
        INamedTypeSymbol? idisposableType,
        INamedTypeSymbol? iasyncDisposableType,
        List<SemanticDiagnostic> outDiags)
    {
        foreach (var localDecl in root.DescendantNodes().OfType<LocalDeclarationStatementSyntax>())
        {
            // Already managed by `using var x = ...;` or `await using var x = ...;`
            if (localDecl.UsingKeyword != default) continue;
            if (localDecl.Parent is UsingStatementSyntax) continue;

            foreach (var variable in localDecl.Declaration.Variables)
            {
                var initExpr = variable.Initializer?.Value;
                if (initExpr is not (ObjectCreationExpressionSyntax or ImplicitObjectCreationExpressionSyntax))
                {
                    continue;
                }

                var createdType = model.GetTypeInfo(initExpr).Type;
                var isDisposable = ImplementsInterface(createdType, idisposableType)
                    || ImplementsInterface(createdType, iasyncDisposableType);
                if (!isDisposable || createdType is null) continue;

                // Exclude Task / Task<T> (Microsoft guidelines: do not dispose Tasks)
                if (IsTaskType(createdType)) continue;

                var localSymbol = model.GetDeclaredSymbol(variable);
                if (localSymbol is null) continue;

                var scope = localDecl.Parent;
                if (scope is not null)
                {
                    var escapedOrDisposed = false;
                    // Check if returned
                    foreach (var ret in scope.DescendantNodes().OfType<ReturnStatementSyntax>())
                    {
                        if (ret.Expression is IdentifierNameSyntax id &&
                            SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(id).Symbol, localSymbol))
                        {
                            escapedOrDisposed = true;
                            break;
                        }
                    }
                    // Check if passed to `using (x)` or `x.Dispose()` / `x.DisposeAsync()` / `x.Close()`
                    if (!escapedOrDisposed)
                    {
                        foreach (var usingStmt in scope.DescendantNodes().OfType<UsingStatementSyntax>())
                        {
                            if (usingStmt.Expression is IdentifierNameSyntax id &&
                                SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(id).Symbol, localSymbol))
                            {
                                escapedOrDisposed = true;
                                break;
                            }
                        }
                    }
                    if (!escapedOrDisposed)
                    {
                        foreach (var inv in scope.DescendantNodes().OfType<InvocationExpressionSyntax>())
                        {
                            if (inv.Expression is MemberAccessExpressionSyntax ma &&
                                ma.Name.Identifier.ValueText is "Dispose" or "DisposeAsync" or "Close" &&
                                ma.Expression is IdentifierNameSyntax id &&
                                SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(id).Symbol, localSymbol))
                            {
                                escapedOrDisposed = true;
                                break;
                            }
                        }
                    }
                    if (escapedOrDisposed) continue;
                }

                if (IsSuppressed(source, localDecl, "CS-SEM-003")) continue;

                var start = Utf16ToUtf8Offset(source, localDecl.SpanStart);
                var end = Utf16ToUtf8Offset(source, localDecl.Span.End);
                outDiags.Add(new SemanticDiagnostic(
                    Path: path,
                    RuleId: "CS-SEM-003",
                    RuleName: "csharp-sem-undisposed-local",
                    Severity: "warning",
                    Start: start,
                    End: end,
                    Message: $"Local `{variable.Identifier.ValueText}` of IDisposable type `{createdType.ToDisplayString()}` is neither wrapped in `using`, returned, nor disposed.",
                    TypeProof: $"Roslyn ITypeSymbol: {createdType.ToDisplayString()} : System.IDisposable",
                    Fix: null
                ));
            }
        }
    }
}
