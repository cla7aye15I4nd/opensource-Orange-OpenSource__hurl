/*
 * Hurl (https://hurl.dev)
 * Copyright (C) 2026 Orange
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *          http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use clap::ArgMatches;
use clap::builder::Styles;
use clap::builder::styling::{AnsiColor, Effects};
use hurl::pretty::PrettyMode;
use hurl::runner::Value;
use hurl_core::input::Input;
use hurl_core::types::{BytesPerSec, Count, DurationUnit};

use super::context::RunContext;
use super::variables::TypeKind;
use super::variables_file::VariablesFile;
use super::{BoolOpt, CliOptions, TlsVersion, commands, duration, get_version, secret};
use super::{CliOptionsError, ErrorFormat, HttpVersion, IpResolve, Output, variables};
use super::{OutputType, Verbosity};

/// Parses the command line arguments given a `context` and default options values.
///
/// Returns a new [`CliOptions`].
pub fn parse_cli_args<I>(
    args: I,
    context: &RunContext,
    default_options: CliOptions,
) -> Result<CliOptions, CliOptionsError>
where
    I: IntoIterator<Item = OsString>,
{
    let styles = Styles::styled()
        .header(AnsiColor::Green.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Cyan.on_default());

    let mut command = clap::Command::new("hurl")
        .version(get_version())
        .disable_colored_help(true)
        .styles(styles)
        .about("Hurl, run and test HTTP requests with plain text")
        // HTTP options
        .arg(commands::aws_sigv4())
        .arg(commands::cacert_file())
        .arg(commands::client_cert_file())
        .arg(commands::compressed())
        .arg(commands::connect_timeout())
        .arg(commands::connect_to())
        .arg(commands::digest())
        .arg(commands::header())
        .arg(commands::http10())
        .arg(commands::http11())
        .arg(commands::http2())
        .arg(commands::http2_prior_knowledge())
        .arg(commands::http3())
        .arg(commands::input_files())
        .arg(commands::insecure())
        .arg(commands::ipv4())
        .arg(commands::ipv6())
        .arg(commands::client_key_file())
        .arg(commands::limit_rate())
        .arg(commands::follow_location())
        .arg(commands::follow_location_trusted())
        .arg(commands::max_filesize())
        .arg(commands::max_redirects())
        .arg(commands::max_time())
        .arg(commands::negotiate())
        .arg(commands::no_cookie_store())
        .arg(commands::no_header())
        .arg(commands::no_proxy())
        .arg(commands::ntlm())
        .arg(commands::path_as_is())
        .arg(commands::pinned_pub_key())
        .arg(commands::proxy())
        .arg(commands::proxy_header())
        .arg(commands::resolve())
        .arg(commands::ssl_no_revoke())
        .arg(commands::tls_max())
        .arg(commands::tls_min())
        .arg(commands::unix_socket())
        .arg(commands::user())
        .arg(commands::user_agent())
        // Output options
        .arg(commands::color())
        .arg(commands::curl())
        .arg(commands::error_format())
        .arg(commands::fail_with_body())
        .arg(commands::include())
        .arg(commands::json())
        .arg(commands::no_color())
        .arg(commands::no_output())
        .arg(commands::no_pretty())
        .arg(commands::output())
        .arg(commands::pretty())
        .arg(commands::progress_bar())
        .arg(commands::verbose())
        .arg(commands::very_verbose())
        .arg(commands::verbosity())
        // Run options
        .arg(commands::continue_on_error())
        .arg(commands::delay())
        .arg(commands::from_entry())
        .arg(commands::jobs())
        .arg(commands::no_assert())
        .arg(commands::no_jsonpath_coercion())
        .arg(commands::parallel())
        .arg(commands::repeat())
        .arg(commands::retry())
        .arg(commands::retry_interval())
        .arg(commands::secret())
        .arg(commands::secrets_file())
        .arg(commands::test())
        .arg(commands::to_entry())
        .arg(commands::variable())
        .arg(commands::variables_file())
        // Report options
        .arg(commands::report_html())
        .arg(commands::report_json())
        .arg(commands::report_junit())
        .arg(commands::report_tap())
        // Other options
        .arg(commands::cookie())
        .arg(commands::cookies_output_file())
        .arg(commands::file_root())
        .arg(commands::glob())
        .arg(commands::netrc())
        .arg(commands::netrc_file())
        .arg(commands::netrc_optional());

    let matches = command.try_get_matches_from_mut(args);
    let matches = match matches {
        Ok(args) => args,
        Err(error) => {
            let color_stdout = default_options
                .color_stdout
                .unwrap_or(context.is_stdout_term());
            return Err(CliOptionsError::from_clap(error, color_stdout));
        }
    };

    // If we've no file input (either from the standard input or from the command line arguments),
    // we just print help and exit.
    if !has_input_files(&matches, context) {
        let color_stdout = default_options
            .color_stdout
            .unwrap_or(context.is_stdout_term());
        let help = if color_stdout {
            command.render_help().ansi().to_string()
        } else {
            command.render_help().to_string()
        };
        return Err(CliOptionsError::NoInput(help));
    }

    let options = parse_arg_matches(&matches, context, default_options)?;
    if options.input_files.is_empty() {
        return Err(CliOptionsError::Error(
            "No input files provided".to_string(),
        ));
    }
    Ok(options)
}

/// Parse command line arguments from `matches`
/// given a run `context` and `default_options`.
fn parse_arg_matches(
    matches: &ArgMatches,
    context: &RunContext,
    default_options: CliOptions,
) -> Result<CliOptions, CliOptionsError> {
    let aws_sigv4 = aws_sigv4(matches, default_options.aws_sigv4);
    let cacert_file = cacert_file(matches, default_options.cacert_file)?;
    let client_cert_file = client_cert_file(matches, default_options.client_cert_file);
    let client_key_file = client_key_file(matches, default_options.client_key_file)?;
    let color_stdout = color(matches, default_options.color_stdout);
    let color_stderr = color(matches, default_options.color_stderr);
    let compressed = compressed(matches, default_options.compressed);
    let connect_timeout = connect_timeout(matches, default_options.connect_timeout)?;
    let connects_to = connects_to(matches, default_options.connects_to);
    let continue_on_error = continue_on_error(matches, default_options.continue_on_error);
    let cookies = cookies(matches, default_options.cookies);
    let cookie_output_file = cookie_output_file(matches, default_options.cookie_output_file);
    let curl_file = curl_file(matches, default_options.curl_file);
    let delay = delay(matches, default_options.delay)?;
    let digest = digest(matches, default_options.digest);
    let error_format = error_format(matches, default_options.error_format)?;
    let fail_with_body = fail_with_body(matches, default_options.fail_with_body);
    let file_root = file_root(matches, default_options.file_root);
    let follow_location = follow_location(matches, default_options.follow_location);
    let follow_location_trusted =
        follow_location_trusted(matches, default_options.follow_location_trusted);
    let from_entry = from_entry(matches, default_options.from_entry);
    let headers = headers(matches, default_options.headers);
    let html_dir = html_dir(matches, default_options.html_dir)?;
    let http_version = http_version(matches, default_options.http_version);
    let no_assert = no_assert(matches, default_options.no_assert);
    let no_jsonpath_coercion = no_jsonpath_coercion(matches, default_options.no_jsonpath_coercion);
    let include = include(matches, default_options.include);
    let input_files = input_files(matches, context)?;
    let insecure = insecure(matches, default_options.insecure);
    let ip_resolve = ip_resolve(matches, default_options.ip_resolve);
    let jobs = jobs(matches, default_options.jobs);
    let json_report_dir = json_report_dir(matches, default_options.json_report_dir)?;
    let junit_file = junit_file(matches, default_options.junit_file);
    let limit_rate = limit_rate(matches, default_options.limit_rate);
    let max_filesize = max_filesize(matches, default_options.max_filesize);
    let max_redirect = max_redirect(matches, default_options.max_redirect)?;
    let negotiate = negotiate(matches, default_options.negotiate);
    let netrc = netrc(matches, default_options.netrc);
    let netrc_file = netrc_file(matches, default_options.netrc_file)?;
    let netrc_optional = netrc_optional(matches, default_options.netrc_optional);
    let no_cookie_store = no_cookie_store(matches, default_options.no_cookie_store);
    let no_headers = no_headers(matches, default_options.no_headers);
    let no_proxy = no_proxy(matches, default_options.no_proxy);
    let ntlm = ntlm(matches, default_options.ntlm);
    let parallel = parallel(matches, default_options.parallel);
    let path_as_is = path_as_is(matches, default_options.path_as_is);
    let pinned_pub_key = pinned_pub_key(matches, default_options.pinned_pub_key);
    let progress_bar = progress_bar(matches, default_options.progress_bar);
    let pretty = pretty(matches, default_options.pretty);
    let proxy = proxy(matches, default_options.proxy);
    let proxy_headers = proxy_headers(matches, default_options.proxy_headers);
    let output = output(matches, default_options.output);
    let output_type = output_type(matches, default_options.output_type);
    let repeat = repeat(matches, default_options.repeat)?;
    let resolves = resolves(matches, default_options.resolves);
    let retry = retry(matches, default_options.retry)?;
    let retry_interval = retry_interval(matches, default_options.retry_interval)?;
    let secrets = secret(matches, default_options.secrets)?;
    let ssl_no_revoke = ssl_no_revoke(matches, default_options.ssl_no_revoke);
    let tap_file = tap_file(matches, default_options.tap_file);
    let test = test(matches, default_options.test);
    let timeout = timeout(matches, default_options.timeout)?;
    let tls_max = tls_max(matches, default_options.tls_max);
    let tls_min = tls_min(matches, default_options.tls_min);
    let to_entry = to_entry(matches, default_options.to_entry);
    let unix_socket = unix_socket(matches, default_options.unix_socket);
    let user = user(matches, default_options.user);
    let user_agent = user_agent(matches, default_options.user_agent);
    let variables = variables(matches, default_options.variables)?;
    let verbosity = verbosity(matches, default_options.verbosity);

    Ok(CliOptions {
        aws_sigv4,
        cacert_file,
        client_cert_file,
        client_key_file,
        color_stdout,
        color_stderr,
        compressed,
        connect_timeout,
        connects_to,
        continue_on_error,
        cookies,
        cookie_output_file,
        curl_file,
        delay,
        digest,
        error_format,
        fail_with_body,
        file_root,
        follow_location,
        follow_location_trusted,
        from_entry,
        headers,
        html_dir,
        http_version,
        include,
        input_files,
        insecure,
        ip_resolve,
        json_report_dir,
        junit_file,
        limit_rate,
        max_filesize,
        max_redirect,
        negotiate,
        netrc,
        netrc_file,
        netrc_optional,
        no_assert,
        no_jsonpath_coercion,
        no_cookie_store,
        no_headers,
        no_proxy,
        ntlm,
        path_as_is,
        pinned_pub_key,
        parallel,
        pretty,
        progress_bar,
        proxy,
        proxy_headers,
        output,
        output_type,
        repeat,
        resolves,
        retry,
        retry_interval,
        secrets,
        ssl_no_revoke,
        tap_file,
        test,
        timeout,
        tls_max,
        tls_min,
        to_entry,
        unix_socket,
        user,
        user_agent,
        variables,
        verbosity,
        jobs,
    })
}

fn aws_sigv4(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "aws_sigv4").or(default_value)
}

fn cacert_file(
    matches: &ArgMatches,
    default_value: Option<PathBuf>,
) -> Result<Option<PathBuf>, CliOptionsError> {
    let Some(path) = get_str(matches, "cacert_file") else {
        return Ok(default_value);
    };
    check_file(path)?;
    Ok(Some(PathBuf::from(path)))
}

fn client_cert_file(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    // --cert are in the form `certificate[:password]`. We don't do any validation here, the certificate
    // file existence is checked later. That's why we have a code rather different from other `file-like` option
    // (`cacert_file` for instance).
    get_string(matches, "client_cert_file").or(default_value)
}

fn client_key_file(
    matches: &ArgMatches,
    default_value: Option<PathBuf>,
) -> Result<Option<PathBuf>, CliOptionsError> {
    let Some(path) = get_str(matches, "client_key_file") else {
        return Ok(default_value);
    };
    check_file(path)?;
    Ok(Some(PathBuf::from(path)))
}

/// Returns true if Hurl output uses ANSI code and false otherwise.
fn color(matches: &ArgMatches, default_value: BoolOpt) -> BoolOpt {
    if has_flag(matches, "no_color") {
        BoolOpt::Set(false)
    } else if has_flag(matches, "color") {
        BoolOpt::Set(true)
    } else {
        default_value
    }
}

fn compressed(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "compressed") {
        true
    } else {
        default_value
    }
}

fn connect_timeout(
    matches: &ArgMatches,
    default_value: Duration,
) -> Result<Duration, CliOptionsError> {
    let Some(s) = get_str(matches, "connect_timeout") else {
        return Ok(default_value);
    };
    duration::duration_from_str(s, DurationUnit::Second)
}

fn connects_to(matches: &ArgMatches, default_value: Vec<String>) -> Vec<String> {
    get_strings(matches, "connect_to").unwrap_or(default_value)
}

fn continue_on_error(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "continue_on_error") {
        true
    } else {
        default_value
    }
}

fn cookies(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "cookie").or(default_value)
}

fn cookie_output_file(matches: &ArgMatches, default_value: Option<PathBuf>) -> Option<PathBuf> {
    get_path_buf(matches, "cookies_output_file").or(default_value)
}

fn curl_file(matches: &ArgMatches, default_value: Option<PathBuf>) -> Option<PathBuf> {
    get_path_buf(matches, "curl").or(default_value)
}

fn delay(matches: &ArgMatches, default_value: Duration) -> Result<Duration, CliOptionsError> {
    let Some(s) = get_str(matches, "delay") else {
        return Ok(default_value);
    };
    duration::duration_from_str(s, DurationUnit::MilliSecond)
}

fn digest(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "digest") {
        true
    } else {
        default_value
    }
}

fn error_format(
    matches: &ArgMatches,
    default_value: ErrorFormat,
) -> Result<ErrorFormat, CliOptionsError> {
    match get_str(matches, "error_format") {
        Some(value) => ErrorFormat::from_str(value),
        None => Ok(default_value),
    }
}

fn fail_with_body(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "fail_with_body") {
        true
    } else {
        default_value
    }
}

fn file_root(matches: &ArgMatches, default_value: Option<PathBuf>) -> Option<PathBuf> {
    get_path_buf(matches, "file_root").or(default_value)
}

fn follow_location(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "follow_location") || has_flag(matches, "follow_location_trusted") {
        true
    } else {
        default_value
    }
}

fn follow_location_trusted(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "follow_location_trusted") {
        true
    } else {
        default_value
    }
}

fn from_entry(matches: &ArgMatches, default_value: Option<usize>) -> Option<usize> {
    get_copied::<u32>(matches, "from_entry")
        .map(|x| x as usize)
        .or(default_value)
}

fn headers(matches: &ArgMatches, default_value: Vec<String>) -> Vec<String> {
    let mut headers = default_value;
    if let Some(header) = get_strings(matches, "header") {
        headers.extend(header);
    }
    headers
}

fn html_dir(
    matches: &ArgMatches,
    default_value: Option<PathBuf>,
) -> Result<Option<PathBuf>, CliOptionsError> {
    get_or_create_dir(matches, "report_html").map(|p| p.or(default_value))
}

fn http_version(matches: &ArgMatches, default_value: Option<HttpVersion>) -> Option<HttpVersion> {
    if has_flag(matches, "http3") {
        Some(HttpVersion::V3)
    } else if has_flag(matches, "http2_prior_knowledge") {
        Some(HttpVersion::V2PriorKnowledge)
    } else if has_flag(matches, "http2") {
        Some(HttpVersion::V2)
    } else if has_flag(matches, "http11") {
        Some(HttpVersion::V11)
    } else if has_flag(matches, "http10") {
        Some(HttpVersion::V10)
    } else {
        default_value
    }
}

fn no_assert(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "no_assert") {
        true
    } else {
        default_value
    }
}

fn no_jsonpath_coercion(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "no_jsonpath_coercion") {
        true
    } else {
        default_value
    }
}

fn include(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "include") {
        true
    } else {
        default_value
    }
}

/// Returns true if we have at least one input files.
/// The input file can be a file, the standard input, or a glob (even a glob returns empty results).
fn has_input_files(matches: &ArgMatches, context: &RunContext) -> bool {
    matches.contains_id("input_files") || matches.contains_id("glob") || !context.is_stdin_term()
}

/// Returns the input files from the positional arguments and the glob options
fn input_files(matches: &ArgMatches, context: &RunContext) -> Result<Vec<Input>, CliOptionsError> {
    let mut files = vec![];
    if let Some(filenames) = get_strs(matches, "input_files") {
        for filename in filenames {
            let path = Path::new(filename);
            if !path.exists() {
                return Err(CliOptionsError::InvalidInputFile(path.to_path_buf()));
            }
            if path.is_file() {
                let file = Input::from(path);
                files.push(file);
            } else if path.is_dir() {
                walks_hurl_files(path, &mut files)?;
            }
        }
    }
    for filename in glob_files(matches)? {
        files.push(filename);
    }
    if files.is_empty() && !context.is_stdin_term() {
        let input = match Input::from_stdin() {
            Ok(input) => input,
            Err(err) => return Err(CliOptionsError::Error(err.to_string())),
        };
        files.push(input);
    }
    Ok(files)
}

/// Walks recursively a directory from `dir` and push Hurl files to `files`.
fn walks_hurl_files(dir: &Path, files: &mut Vec<Input>) -> Result<(), CliOptionsError> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Err(CliOptionsError::InvalidInputFile(dir.to_path_buf()));
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return Err(CliOptionsError::InvalidInputFile(dir.to_path_buf()));
        };
        let path = entry.path();
        if path.is_dir() {
            walks_hurl_files(&path, files)?;
        } else if entry.path().extension() == Some("hurl".as_ref()) {
            files.push(Input::from(entry.path()));
        }
    }
    Ok(())
}

fn insecure(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "insecure") {
        true
    } else {
        default_value
    }
}

fn ip_resolve(matches: &ArgMatches, default_value: Option<IpResolve>) -> Option<IpResolve> {
    if has_flag(matches, "ipv6") {
        Some(IpResolve::IpV6)
    } else if has_flag(matches, "ipv4") {
        Some(IpResolve::IpV4)
    } else {
        default_value
    }
}

fn jobs(matches: &ArgMatches, default_value: Option<usize>) -> Option<usize> {
    get_copied::<u32>(matches, "jobs")
        .map(|j| j as usize)
        .or(default_value)
}

fn json_report_dir(
    matches: &ArgMatches,
    default_value: Option<PathBuf>,
) -> Result<Option<PathBuf>, CliOptionsError> {
    get_or_create_dir(matches, "report_json").map(|p| p.or(default_value))
}

fn junit_file(matches: &ArgMatches, default_value: Option<PathBuf>) -> Option<PathBuf> {
    get_path_buf(matches, "report_junit").or(default_value)
}

fn limit_rate(matches: &ArgMatches, default_value: Option<BytesPerSec>) -> Option<BytesPerSec> {
    get_copied::<u64>(matches, "limit_rate")
        .map(BytesPerSec)
        .or(default_value)
}

fn max_filesize(matches: &ArgMatches, default_value: Option<u64>) -> Option<u64> {
    get_copied::<u64>(matches, "max_filesize").or(default_value)
}

fn max_redirect(matches: &ArgMatches, default_value: Count) -> Result<Count, CliOptionsError> {
    get_count(matches, "max_redirects", "--max-redirs").map(|c| c.unwrap_or(default_value))
}

fn negotiate(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "negotiate") {
        true
    } else {
        default_value
    }
}

fn netrc(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "netrc") {
        true
    } else {
        default_value
    }
}

fn netrc_file(
    matches: &ArgMatches,
    default_value: Option<PathBuf>,
) -> Result<Option<PathBuf>, CliOptionsError> {
    let Some(path) = get_str(matches, "netrc_file") else {
        return Ok(default_value);
    };
    check_file(path)?;
    Ok(Some(PathBuf::from(path)))
}

fn netrc_optional(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "netrc_optional") {
        true
    } else {
        default_value
    }
}

fn no_cookie_store(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "no_cookie_store") {
        true
    } else {
        default_value
    }
}

fn no_headers(matches: &ArgMatches, default_value: Vec<String>) -> Vec<String> {
    let mut all_no_headers = default_value;
    if let Some(no_headers) = get_strings(matches, "no_header") {
        all_no_headers.extend(no_headers);
    }
    all_no_headers
}

fn no_proxy(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "no_proxy").or(default_value)
}

fn ntlm(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "ntlm") {
        true
    } else {
        default_value
    }
}

fn output(matches: &ArgMatches, default_value: Option<Output>) -> Option<Output> {
    get_str(matches, "output")
        .map(Output::new)
        .or(default_value)
}

fn output_type(matches: &ArgMatches, default_value: OutputType) -> OutputType {
    if has_flag(matches, "json") {
        OutputType::Json
    } else if has_flag(matches, "no_output") {
        OutputType::NoOutput
    } else {
        default_value
    }
}

fn parallel(matches: &ArgMatches, default_value: BoolOpt) -> BoolOpt {
    if has_flag(matches, "parallel") {
        BoolOpt::Set(true)
    } else {
        default_value
    }
}

fn path_as_is(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "path_as_is") {
        true
    } else {
        default_value
    }
}

fn pinned_pub_key(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "pinned_pub_key").or(default_value)
}

fn pretty(matches: &ArgMatches, default_value: PrettyMode) -> PrettyMode {
    if has_flag(matches, "pretty") {
        PrettyMode::Force
    } else if has_flag(matches, "no_pretty") {
        PrettyMode::None
    } else {
        default_value
    }
}

fn progress_bar(matches: &ArgMatches, default_value: BoolOpt) -> BoolOpt {
    if has_flag(matches, "progress_bar") {
        BoolOpt::Set(true)
    } else {
        default_value
    }
}

fn proxy(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "proxy").or(default_value)
}

fn proxy_headers(matches: &ArgMatches, default_value: Vec<String>) -> Vec<String> {
    let mut proxy_headers = default_value;
    if let Some(proxy_header) = get_strings(matches, "proxy_header") {
        proxy_headers.extend(proxy_header);
    }
    proxy_headers
}

fn repeat(
    matches: &ArgMatches,
    default_value: Option<Count>,
) -> Result<Option<Count>, CliOptionsError> {
    get_count(matches, "repeat", "--repeat").map(|c| c.or(default_value))
}

fn resolves(matches: &ArgMatches, default_value: Vec<String>) -> Vec<String> {
    get_strings(matches, "resolve").unwrap_or(default_value)
}

fn retry(
    matches: &ArgMatches,
    default_value: Option<Count>,
) -> Result<Option<Count>, CliOptionsError> {
    get_count(matches, "retry", "--retry").map(|c| c.or(default_value))
}

fn retry_interval(
    matches: &ArgMatches,
    default_value: Duration,
) -> Result<Duration, CliOptionsError> {
    let Some(s) = get_str(matches, "retry_interval") else {
        return Ok(default_value);
    };
    duration::duration_from_str(s, DurationUnit::MilliSecond)
}

fn secret(
    matches: &ArgMatches,
    default_value: HashMap<String, String>,
) -> Result<HashMap<String, String>, CliOptionsError> {
    let mut all_secrets = default_value;

    // Secrets are always parsed as string.
    let type_kind = TypeKind::String;

    // Add secrets from files:
    if let Some(filenames) = get_strings(matches, "secrets_file") {
        for f in &filenames {
            let filename = Path::new(f);
            let vars = VariablesFile::open(filename, type_kind)?;
            for var in vars {
                let (name, value) = var?;
                secret::add_secret(&mut all_secrets, name, value)?;
            }
        }
    }

    // Finally, add single secrets.
    if let Some(secrets) = get_strings(matches, "secret") {
        for s in secrets {
            let (name, value) = variables::parse(&s, type_kind)?;
            secret::add_secret(&mut all_secrets, name, value)?;
        }
    }
    Ok(all_secrets)
}

fn ssl_no_revoke(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "ssl_no_revoke") {
        true
    } else {
        default_value
    }
}

fn tap_file(matches: &ArgMatches, default_value: Option<PathBuf>) -> Option<PathBuf> {
    get_path_buf(matches, "report_tap").or(default_value)
}

fn test(matches: &ArgMatches, default_value: bool) -> bool {
    if has_flag(matches, "test") {
        true
    } else {
        default_value
    }
}

fn timeout(matches: &ArgMatches, default_value: Duration) -> Result<Duration, CliOptionsError> {
    let Some(s) = get_str(matches, "max_time") else {
        return Ok(default_value);
    };
    duration::duration_from_str(s, DurationUnit::Second)
}

fn tls_max(matches: &ArgMatches, default_value: Option<TlsVersion>) -> Option<TlsVersion> {
    match get_str(matches, "tls_max") {
        Some(version) => {
            // We can unwrap here because the option parsing has been configured with only the possible values.
            Some(TlsVersion::from_str(version).unwrap())
        }
        None => default_value,
    }
}

fn tls_min(matches: &ArgMatches, default_value: Option<TlsVersion>) -> Option<TlsVersion> {
    match get_str(matches, "tls_min") {
        Some(version) => {
            // We can unwrap here because the option parsing has been configured with only the possible values.
            Some(TlsVersion::from_str(version).unwrap())
        }
        None => default_value,
    }
}

fn to_entry(matches: &ArgMatches, default_value: Option<usize>) -> Option<usize> {
    get_copied::<u32>(matches, "to_entry")
        .map(|x| x as usize)
        .or(default_value)
}

fn unix_socket(matches: &ArgMatches, default_value: Option<PathBuf>) -> Option<PathBuf> {
    get_path_buf(matches, "unix_socket").or(default_value)
}

fn user(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "user").or(default_value)
}

fn user_agent(matches: &ArgMatches, default_value: Option<String>) -> Option<String> {
    get_string(matches, "user_agent").or(default_value)
}

/// Returns a map of variables from the command line options `matches`.
fn variables(
    matches: &ArgMatches,
    default_value: HashMap<String, Value>,
) -> Result<HashMap<String, Value>, CliOptionsError> {
    let mut variables = default_value;

    // Variables are typed, based on their values.
    let type_kind = TypeKind::Inferred;

    // Add variables from files:
    if let Some(filenames) = get_strings(matches, "variables_file") {
        for f in &filenames {
            let filename = Path::new(f);
            let vars = VariablesFile::open(filename, type_kind)?;
            for var in vars {
                let (name, value) = var?;
                variables.insert(name.to_string(), value);
            }
        }
    }

    // Add single variables from command line.
    if let Some(input) = get_strings(matches, "variable") {
        for s in input {
            let (name, value) = variables::parse(&s, type_kind)?;
            variables.insert(name.to_string(), value);
        }
    }

    Ok(variables)
}

fn verbosity(matches: &ArgMatches, default_value: Option<Verbosity>) -> Option<Verbosity> {
    if has_flag(matches, "verbose") {
        Some(Verbosity::Verbose)
    } else if has_flag(matches, "very_verbose") {
        Some(Verbosity::Debug)
    } else {
        match get_str(matches, "verbosity") {
            Some(value) => Verbosity::from_str(value).ok(),
            None => default_value,
        }
    }
}

/// Returns a list of path names from the command line options `matches`.
fn glob_files(matches: &ArgMatches) -> Result<Vec<Input>, CliOptionsError> {
    let mut all_files = vec![];
    if let Some(exprs) = get_strs(matches, "glob") {
        for expr in exprs {
            let paths = match glob::glob(expr) {
                Ok(paths) => paths,
                Err(_) => {
                    return Err(CliOptionsError::Error(
                        "Failed to read glob pattern".to_string(),
                    ));
                }
            };
            let mut files = vec![];
            for entry in paths {
                match entry {
                    Ok(path) => files.push(Input::from(path)),
                    Err(_) => {
                        return Err(CliOptionsError::Error(
                            "Failed to read glob pattern".to_string(),
                        ));
                    }
                }
            }
            if files.is_empty() {
                return Err(CliOptionsError::InvalidInputFile(PathBuf::from(&expr)));
            }
            all_files.extend(files);
        }
    }
    Ok(all_files)
}

/// Checks if the command line `matches` has a `name` flag.
fn has_flag(matches: &ArgMatches, name: &'static str) -> bool {
    matches.get_one::<bool>(name) == Some(&true)
}

/// Returns an optional `String` from the command line `matches` given the option `name`.
/// Use this when the value is stored; use [`get_str`] when it's only parsed or borrowed.
fn get_string(matches: &ArgMatches, name: &'static str) -> Option<String> {
    get_str(matches, name).map(String::from)
}

/// Returns an optional `&str` from the command line `matches` given the option `name`.
/// Use this when the value is only parsed or borrowed; use [`get_string`] when it's stored.
fn get_str<'a>(matches: &'a ArgMatches, name: &'static str) -> Option<&'a str> {
    matches.get_one::<String>(name).map(String::as_str)
}

/// Returns an optional copy of a value of type `T` (integers for instance) from the command
/// line `matches` given the option `name`.
fn get_copied<T: Copy + Send + Sync + 'static>(
    matches: &ArgMatches,
    name: &'static str,
) -> Option<T> {
    matches.get_one::<T>(name).copied()
}

/// Returns an optional `Count` from the command line `matches` given the option `name`.
fn get_count(
    matches: &ArgMatches,
    name: &'static str,
    display: &'static str,
) -> Result<Option<Count>, CliOptionsError> {
    match get_copied::<i32>(matches, name) {
        Some(m) => {
            let count = Count::try_from(m).map_err(|error| {
                let message = format!("invalid value '{m}' for '{display} <NUM>' ({error})");
                CliOptionsError::Error(message)
            })?;
            Ok(Some(count))
        }
        None => Ok(None),
    }
}

/// Returns an optional list of `String` from the command line `matches` given the option `name`.
/// Use this when the values are stored; use [`get_strs`] when they're only read.
fn get_strings(matches: &ArgMatches, name: &'static str) -> Option<Vec<String>> {
    get_strs(matches, name).map(|v| v.map(String::from).collect())
}

/// Returns an optional iterator of `&str` from the command line `matches` given the option `name`.
/// Use this when the values are only read; use [`get_strings`] when they're stored.
fn get_strs<'a>(
    matches: &'a ArgMatches,
    name: &'static str,
) -> Option<impl Iterator<Item = &'a str>> {
    matches
        .get_many::<String>(name)
        .map(|v| v.map(String::as_str))
}

/// Returns an optional `PathBuf` from the command line `matches` given the option `name`.
fn get_path_buf(matches: &ArgMatches, name: &'static str) -> Option<PathBuf> {
    get_str(matches, name).map(PathBuf::from)
}

/// Checks that `path` is a file.
fn check_file(path: &str) -> Result<(), CliOptionsError> {
    let path = Path::new(path);
    if !path.is_file() {
        let message = format!("File {} is not a file", path.display());
        return Err(CliOptionsError::Error(message));
    }
    Ok(())
}

/// Returns an optional directory `PathBuf` from the command line `matches` given the option `name`.
/// The directory is created (with its parents) if it doesn't exist. Returns an error if it can't
/// be created, or if the path exists but isn't a directory.
fn get_or_create_dir(
    matches: &ArgMatches,
    name: &'static str,
) -> Result<Option<PathBuf>, CliOptionsError> {
    let Some(dir) = get_str(matches, name) else {
        return Ok(None);
    };
    let path = PathBuf::from(dir);
    if !path.exists() {
        fs::create_dir_all(&path).map_err(|_| {
            let message = format!("Directory {} can not be created", path.display());
            CliOptionsError::Error(message)
        })?;
    } else if !path.is_dir() {
        let message = format!("{} is not a valid directory", path.display());
        return Err(CliOptionsError::Error(message));
    }
    Ok(Some(path))
}
