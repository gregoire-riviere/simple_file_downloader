defmodule SimpleFileDownloader.AdminDirectoryTest do
  use ExUnit.Case

  alias SimpleFileDownloader.Admin

  setup do
    root = Path.join(System.tmp_dir!(), "sfd_directory_#{System.unique_integer([:positive])}")
    File.mkdir_p!(root)
    previous_data_dir = System.get_env("SFD_DATA_DIR")
    previous_admin = Application.get_env(:simple_file_downloader, :admin)
    System.put_env("SFD_DATA_DIR", root)
    Application.put_env(:simple_file_downloader, :admin, %{root_dir: root, template_dir: "web"})

    on_exit(fn ->
      if previous_data_dir, do: System.put_env("SFD_DATA_DIR", previous_data_dir), else: System.delete_env("SFD_DATA_DIR")
      if previous_admin, do: Application.put_env(:simple_file_downloader, :admin, previous_admin), else: Application.delete_env(:simple_file_downloader, :admin)
      File.rm_rf!(root)
    end)

    %{root: root}
  end

  test "lists sorted entries with sizes, excludes symlinks and renders escaped names", %{root: root} do
    File.mkdir!(Path.join(root, "Dossier"))
    File.write!(Path.join(root, "<fichier>.txt"), "hello")
    File.ln_s!(Path.join(root, "<fichier>.txt"), Path.join(root, "lien"))

    assert {:ok, %{entries: [directory, file]}} = Admin.list_directory("")
    assert directory.type == :directory
    assert file.size == 5
    assert file.name == "<fichier>.txt"
    html = Admin.render_explorer([directory, file], "", file.rel_path)
    assert html =~ "&lt;fichier&gt;.txt"
    assert html =~ "5 B"
    assert html =~ "file-item selected"
    refute html =~ "<fichier>"
  end

  test "rejects traversal and symlink paths", %{root: root} do
    File.ln_s!(System.tmp_dir!(), Path.join(root, "outside"))
    assert {:error, _} = Admin.list_directory("../")
    assert {:error, _} = Admin.list_directory("outside")
    assert {:error, _} = Admin.list_directory("missing")
  end
end
