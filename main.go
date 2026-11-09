// Точка входа: запускает консольный интерфейс агента.
package main

import (
	"fmt"
	"os"

	"note-agent/internal/cli"
)

func main() {
	if err := cli.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Критическая ошибка:", err)
		os.Exit(1)
	}
}
