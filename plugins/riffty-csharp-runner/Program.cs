using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RifftyCSharpRunner;

public sealed record InputFile(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("source")] string Source
);

public sealed record AnalyzeRequest(
    [property: JsonPropertyName("files")] List<InputFile> Files,
    [property: JsonPropertyName("root")] string? Root
);

public sealed record SuggestedEdit(
    [property: JsonPropertyName("start")] int Start,
    [property: JsonPropertyName("end")] int End,
    [property: JsonPropertyName("replacement")] string Replacement
);

public sealed record SuggestedFix(
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("applicability")] string Applicability,
    [property: JsonPropertyName("edits")] List<SuggestedEdit> Edits
);

public sealed record SemanticDiagnostic(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("rule_id")] string RuleId,
    [property: JsonPropertyName("rule_name")] string RuleName,
    [property: JsonPropertyName("severity")] string Severity,
    [property: JsonPropertyName("start")] int Start,
    [property: JsonPropertyName("end")] int End,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("type_proof")] string? TypeProof,
    [property: JsonPropertyName("fix")] SuggestedFix? Fix
);

public sealed record AnalyzeResponse(
    [property: JsonPropertyName("schema_version")] string SchemaVersion,
    [property: JsonPropertyName("roslyn_version")] string RoslynVersion,
    [property: JsonPropertyName("elapsed_ms")] long ElapsedMs,
    [property: JsonPropertyName("diagnostics")] List<SemanticDiagnostic> Diagnostics
);

public static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--self-test")
        {
            return SelfTest.Run();
        }

        try
        {
            var sw = Stopwatch.StartNew();
            using var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
            var raw = reader.ReadToEnd();
            if (string.IsNullOrWhiteSpace(raw))
            {
                Console.Error.WriteLine("riffty-csharp-runner: empty stdin payload");
                return 2;
            }

            var req = JsonSerializer.Deserialize<AnalyzeRequest>(raw, JsonOptions);
            if (req is null)
            {
                Console.Error.WriteLine("riffty-csharp-runner: invalid JSON request");
                return 2;
            }

            var diagnostics = RoslynAnalyzer.AnalyzeWorkspace(req.Files ?? []);
            sw.Stop();

            var resp = new AnalyzeResponse(
                SchemaVersion: "riffty-csharp-semantic.v1",
                RoslynVersion: typeof(Microsoft.CodeAnalysis.CSharp.CSharpCompilation).Assembly.GetName().Version?.ToString() ?? "unknown",
                ElapsedMs: sw.ElapsedMilliseconds,
                Diagnostics: diagnostics
            );

            Console.Out.Write(JsonSerializer.Serialize(resp, JsonOptions));
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"riffty-csharp-runner error: {ex.Message}");
            return 1;
        }
    }
}
