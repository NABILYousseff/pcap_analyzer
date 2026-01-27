#include "analyzer.h"
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
/**
 * @brief Main entry point for the network analysis tool.
 *
 * This function parses command-line arguments to get the PCAP file path and
 * an optional services file path, then initiates the analysis process.
 */
int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "Usage: %s (capture.pcap ou captures/)\n", argv[0]);
    return 1;
  }

  const char *source_path = argv[1]; // Can be a file or directory
  const char *services_path = (argc >= 3) ? argv[2] : "data/services.txt";
  const char *ethertypes_path = (argc >= 4) ? argv[3] : "data/ethertypes.txt";
  const char *oui_db_path = (argc >= 5) ? argv[4] : "data/oui.txt";

  struct stat path_stat;
  if (stat(source_path, &path_stat) != 0) {
    fprintf(stderr, "Error accessing path %s: %s\n", source_path,
            strerror(errno));
    return 1;
  }

  fprintf(stderr, "Starting analysis on %s...\n",
          S_ISDIR(path_stat.st_mode) ? "directory" : "file");

  if (run_analysis(source_path, services_path, ethertypes_path, oui_db_path,
                   "assets.json", "assets.csv", "routers.json",
                   "external_hosts.csv") != 0) {
    fprintf(stderr, "Analysis failed.\n");
    return 1;
  }

  return 0;
}
