/*
 * What main() makes of the end of a trace: the engine and its plugins are replaced by this file, which takes the
 * place of drakvuf.cpp.
 */
#define main drakvuf_main
#include "main.cpp"
#undef main

#include <check.h>

static int loop_ends_with;
static int stop_loop_ends_with;
static uint64_t refused;
static int plugins_running;
static bool plugins_stopped;
static int failing_plugin = -1;
static bool waited_for_others;

drakvuf_c::drakvuf_c(const char*, const char*, const char*, output_format_t output, bool leave_paused, bool, addr_t, bool,
    uint64_t, const std::set<uint64_t>&, bool, bool)
    : leave_paused{ leave_paused }, format{ output }
{
    (void)drakvuf;
    (void)plugins;
    (void)injector_to_be_freed;
    (void)format;
}

drakvuf_c::~drakvuf_c() = default;

int drakvuf_c::is_interrupted()
{
    return interrupted;
}

void drakvuf_c::interrupt(int signal)
{
    interrupted = signal;
}

uint64_t drakvuf_c::refused_breakpoints()
{
    return refused;
}

void drakvuf_c::loop(int)
{
    interrupted = loop_ends_with;
}

int drakvuf_c::start_plugins(const bool*, const plugins_options*)
{
    return 1;
}

// As the real one: a failure of one is the answer for all it was asked for
int drakvuf_c::stop_plugins(const bool* plugin_list)
{
    plugins_stopped = true;
    if (failing_plugin >= 0 && plugin_list[failing_plugin])
        return -1;
    return plugins_running;
}

void drakvuf_c::plugin_stop_loop(int, const bool* plugin_list)
{
    waited_for_others = true;
    for (int i = 0; i < __DRAKVUF_PLUGIN_LIST_MAX; i++)
        waited_for_others &= plugin_list[i] == (i != failing_plugin);
    interrupted = stop_loop_ends_with;
}

bool drakvuf_c::enable_parallel_events()
{
    return true;
}

void drakvuf_c::toggle_context_interception(GSList*) {}

void drakvuf_c::exit_thread(vmi_pid_t, uint32_t) {}

void drakvuf_c::terminate(vmi_pid_t, uint32_t, vmi_pid_t, int, std::shared_ptr<const std::unordered_map<vmi_pid_t, bool>>) {}

injector_status_t drakvuf_c::write_file(vmi_pid_t, uint32_t, const char*, const char*, int, bool)
{
    return INJECTOR_SUCCEEDED;
}

injector_status_t drakvuf_c::inject_cmd(vmi_pid_t, uint32_t, const char*, const char*, injection_method_t, const char*,
    const char*, int, bool, int, const char* [], const char*, vmi_pid_t*)
{
    return INJECTOR_SUCCEEDED;
}

static int trace(int ends_with)
{
    char name[] = "drakvuf", r[] = "-r", profile[] = "profile.json", d[] = "-d", domain[] = "1", w[] = "--wait-stop-plugins", s[] = "5";
    char* argv[] = { name, r, profile, d, domain, w, s, nullptr };

    loop_ends_with = ends_with;
    plugins_stopped = false;
    optind = 0;
    int rc = drakvuf_main(7, argv);
    drakvuf.reset();
    return rc;
}

START_TEST(test_a_trace_that_ran_to_its_end)
{
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), SUCCESS);
    ck_assert(plugins_stopped);
    ck_assert_int_eq(trace(SIGINT), SUCCESS);
    ck_assert_int_eq(trace(SIGHUP), SUCCESS);
    ck_assert_int_eq(trace(SIGTERM), SUCCESS);
    ck_assert_int_eq(trace(SIGDRAKVUFPOWEROFF), POWER_OFF);
    ck_assert_int_eq(trace(SIGDRAKVUFKERNELPANIC), KERNEL_PANIC);
}
END_TEST

// The guest can cause some of them: whoever reads the status has to learn that the trace is not whole
START_TEST(test_a_trace_that_ended_on_an_error)
{
    ck_assert_int_eq(trace(SIGDRAKVUFERROR), TRACE_INCOMPLETE);
    ck_assert(plugins_stopped);
    // The loop did not even start
    ck_assert_int_eq(trace(0), TRACE_INCOMPLETE);

    // Also with plugins that take a while to stop, and when the error comes only then
    plugins_running = 1;
    ck_assert_int_eq(trace(SIGDRAKVUFERROR), TRACE_INCOMPLETE);
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), SUCCESS);
    stop_loop_ends_with = SIGDRAKVUFERROR;
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), TRACE_INCOMPLETE);
    stop_loop_ends_with = SIGDRAKVUFTIMEOUT;
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), PLUGINS_STOP_TIMEOUT);
    stop_loop_ends_with = 0;
    plugins_running = 0;
}
END_TEST

// The guest can make one plugin's stop fail: the others still get the time to write their dumps and files
START_TEST(test_a_plugin_that_fails_to_stop)
{
    failing_plugin = 3;
    waited_for_others = false;
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), FAIL);
    ck_assert(!waited_for_others);

    plugins_running = 1;
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), FAIL);
    ck_assert(waited_for_others);
    stop_loop_ends_with = SIGDRAKVUFTIMEOUT;
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), PLUGINS_STOP_TIMEOUT);
    stop_loop_ends_with = 0;
    plugins_running = 0;
    failing_plugin = -1;
}
END_TEST

START_TEST(test_a_trace_with_breakpoints_left_out)
{
    refused = 3;
    ck_assert_int_eq(trace(SIGDRAKVUFTIMEOUT), TRACE_INCOMPLETE);
    refused = 0;
}
END_TEST

int main()
{
    Suite* s = suite_create("drakvuf");
    TCase* tc_core = tcase_create("Exit status");
    tcase_add_test(tc_core, test_a_trace_that_ran_to_its_end);
    tcase_add_test(tc_core, test_a_trace_that_ended_on_an_error);
    tcase_add_test(tc_core, test_a_plugin_that_fails_to_stop);
    tcase_add_test(tc_core, test_a_trace_with_breakpoints_left_out);
    suite_add_tcase(s, tc_core);

    SRunner* sr = srunner_create(s);
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
